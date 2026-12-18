// Account list, standard + post-quantum account creation, PQ message tools, smart-account status.
import { ACCOUNT_TYPES, addAccount, removeAccount, setActiveAccount, nextIndex, eoaWallet, canDerive, newPqAccountRecord, pqSecurityNote } from '../lib/accounts.js';
import { generateMnemonic256, entropyBits, isValidMnemonic, normalizeMnemonic, recoveryInfo } from '../lib/recovery.js';
import { resolveKeys, signMessage } from '../lib/signers.js';
import { PQ_ALGS, DEFAULT_PQ_ALG, verify as pqVerify, describeAlg } from '../lib/pq.js';
import { probeAA, AA_STATUS_TEXT } from '../lib/aa.js';
import { fromHex } from '../lib/util.js';

export function register(ctx) {
  const { S, A, bodies, esc, short, val, setErr, busy, modal, closeModal, getSess, load } = ctx;
  const badge = (a) => `<span class="badge b-${a.type}">${ACCOUNT_TYPES[a.type].badge}</span>`;

  A.acctMenu = () => {
    const rows = S.accounts.map((a) => `<div class="act"><button class="pill grow" data-act="acctPick" data-id="${esc(a.id)}"><span class="dot ${a.id === S.active.id ? 'ok' : ''}"></span>${badge(a)}${esc(a.label)} <span class="mut mono">${esc(short(a.type === 'multisig' ? a.contract || 'not deployed' : a.address))}</span></button>${a.id === 'eoa-0' ? '' : `<button class="pill" data-act="acctRemove" data-id="${esc(a.id)}" aria-label="Remove ${esc(a.label)}">Remove</button>`}</div>`).join('');
    modal(`<h2>Accounts</h2><p>Each account type is labelled. Websites can only use your regular accounts.</p>${rows}
    <button class="btn ghost" data-act="acctAddMenu">Add account</button><button class="btn ghost" data-act="aaStatus">Smart-account status</button><button class="btn ghost" data-act="close">Close</button>`);
  };
  A.acctPick = async (b) => { await setActiveAccount(b.dataset.id); closeModal(); await ctx.afterStateChange(); };
  A.acctRemove = async (b) => { try { await removeAccount(b.dataset.id); await ctx.afterStateChange(); A.acctMenu(); } catch (e) { setErr(e.message); } };

  A.acctAddMenu = async () => {
    const ss = await getSess(); const mn = ss && canDerive(ss.s);
    const why = mn ? '' : ' <span class="mut">(needs a recovery-phrase wallet)</span>';
    modal(`<h2>Add account</h2>
    <button class="btn ghost" data-act="acctNewEoa" ${mn ? '' : 'disabled'}>New account${why}</button>
    <button class="btn ghost" data-act="pqForm">Post-quantum key</button><p class="mut small">${ACCOUNT_TYPES.pq.blurb}</p>
    <button class="btn ghost" data-act="msForm">Multisig account</button><p class="mut small">${ACCOUNT_TYPES.multisig.blurb}</p>
    <button class="btn ghost" disabled>Smart account (awaiting network support)</button><p class="mut small">${ACCOUNT_TYPES.smart.blurb}</p>
    <div class="err"></div><button class="btn ghost" data-act="acctMenu">Back</button>`);
  };
  A.acctNewEoa = async () => {
    try {
      const ss = await getSess(); if (!ss) return ctx.lock();
      const index = nextIndex(S.accounts, 'eoa');
      const w = eoaWallet(ss.s, index);
      const a = await addAccount({ type: 'eoa', label: 'Account ' + (index + 1), index, address: w.address });
      await setActiveAccount(a.id); closeModal(); await ctx.afterStateChange();
    } catch (e) { setErr(e.message); }
  };

  A.pqForm = async () => {
    const ss = await getSess(); if (!ss) return ctx.lock();
    const info = recoveryInfo(ss.s);
    if (!info.pqRoot) return A.pqRecStart();
    modal(`<h2>New post-quantum key</h2><div class="note">A NIST post-quantum signing key for <b>${esc(ctx.NET.name)}</b> only (chain ${ctx.NET.chainId}), derived from your ${info.pqRoot === 'main' ? '24-word wallet phrase' : 'separate 24-word PQ recovery phrase'}. It is not an onchain account: it cannot hold funds or send transactions on any network today.</div>
    <label for="pl">Label</label><input id="pl" value="PQ key ${nextIndex(S.accounts, 'pq') + 1}" maxlength="32"><label for="pa">Algorithm</label>
    <select id="pa">${Object.keys(PQ_ALGS).map((k) => `<option value="${k}" ${k === DEFAULT_PQ_ALG ? 'selected' : ''}>${esc(describeAlg(k))}</option>`).join('')}</select>
    <div class="err"></div><button class="btn" data-act="pqCreate">Create key</button><button class="btn ghost" data-act="acctAddMenu">Back</button>`);
  };

  // ---- Separate 256-bit recovery phrase for post-quantum keys (for wallets whose main phrase is 12 words or a raw key) ----
  A.pqRecStart = () => modal(`<h2>PQ recovery phrase needed</h2><div class="note warn">Post-quantum keys are derived from a phrase, so they can be no stronger than it. ${S.recovery && S.recovery.mainBits ? 'Your wallet phrase carries ' + S.recovery.mainBits + ' bits' : 'This wallet has no recovery phrase'}, below the 256 bits QPouch requires. QPouch will not derive post-quantum keys from it.</div>
    <p>Your accounts, address and recovery phrase do <b>not</b> change. A separate 24-word phrase will back post-quantum keys only. Back it up on paper, apart from your wallet phrase.</p>
    <label for="rpw">Password</label><input id="rpw" type="password" autocomplete="current-password"><div class="err"></div>
    <button class="btn" data-act="pqRecGen">Generate a 24-word phrase</button><button class="btn ghost" data-act="pqRecImportForm">I already have a PQ phrase</button><button class="btn ghost" data-act="close">Cancel</button>`);
  const wordGrid = (p) => `<div class="words">${p.split(' ').map((w, i) => `<div><i>${i + 1}</i>${esc(w)}</div>`).join('')}</div>`;
  A.pqRecGen = async (b) => {
    busy(b, true, 'Checking…');
    try {
      const pw = ctx.$('#rpw').value; await ctx.tryOpen(pw, load(ctx.STORE).box);
      S.tmp = { pw, pqPhrase: generateMnemonic256() };
      modal(`<h2>Your PQ recovery phrase</h2><p>Write these 24 words on paper. Anyone with them can recreate your post-quantum keys. QPouch cannot recover them for you.</p>${wordGrid(S.tmp.pqPhrase)}<div class="note warn">Never type this phrase into a website. It is different from your wallet phrase.</div><button class="btn" data-act="pqRecConfirm">I've written it down</button><button class="btn ghost" data-act="close">Cancel</button>`);
    } catch (e) { busy(b, false, 'Generate a 24-word phrase'); setErr(e.message); }
  };
  A.pqRecConfirm = () => {
    const w = S.tmp.pqPhrase.split(' '), pool = [...w.keys()], q = [];
    while (q.length < 3) q.push(pool.splice(crypto.getRandomValues(new Uint32Array(1))[0] % pool.length, 1)[0]);
    S.tmp.q = q.sort((a, b) => a - b);
    modal(`<h2>Confirm your backup</h2>${S.tmp.q.map((n, i) => `<label for="pq${i}">Word #${n + 1}</label><input id="pq${i}" autocomplete="off" autocapitalize="none" spellcheck="false">`).join('')}<div class="err"></div><button class="btn" data-act="pqRecSave">Save PQ recovery phrase</button>`);
  };
  A.pqRecSave = async (b) => {
    const w = S.tmp.pqPhrase.split(' ');
    if (!S.tmp.q.every((n, i) => val('pq' + i).toLowerCase() === w[n])) return setErr('One or more words are wrong. Check your written backup.');
    busy(b, true, 'Encrypting…');
    try { await ctx.savePqPhrase(S.tmp.pw, S.tmp.pqPhrase); S.tmp = null; await ctx.afterStateChange(); A.pqForm(); } catch (e) { busy(b, false, 'Save PQ recovery phrase'); setErr(e.message); }
  };
  A.pqRecImportForm = () => modal(`<h2>Use an existing PQ phrase</h2><p>Enter the 24-word PQ recovery phrase you saved earlier. Keys with the same algorithm, network and index come back identical.</p><label for="rim">24-word phrase</label><textarea id="rim" autocomplete="off" autocapitalize="none" spellcheck="false"></textarea><label for="rpw">Password</label><input id="rpw" type="password" autocomplete="current-password"><div class="err"></div><button class="btn" data-act="pqRecImport">Save</button><button class="btn ghost" data-act="close">Cancel</button>`);
  A.pqRecImport = async (b) => {
    const phrase = normalizeMnemonic(ctx.$('#rim').value);
    if (!isValidMnemonic(phrase) || entropyBits(phrase) !== 256) return setErr('That must be a valid 24-word (256-bit) phrase.');
    busy(b, true, 'Encrypting…');
    try { await ctx.savePqPhrase(ctx.$('#rpw').value, phrase); await ctx.afterStateChange(); A.pqForm(); } catch (e) { busy(b, false, 'Save'); setErr(e.message); }
  };
  A.pqCreate = async (b) => {
    busy(b, true, 'Generating…');
    try {
      const ss = await getSess(); if (!ss) return ctx.lock();
      const rec = await newPqAccountRecord(ss.s, ctx.$('#pa').value, nextIndex(S.accounts, 'pq'), val('pl') || 'PQ key', ctx.NET.chainId);
      const a = await addAccount(rec); await setActiveAccount(a.id); closeModal(); await ctx.afterStateChange();
    } catch (e) { busy(b, false, 'Create key'); setErr(e.message); }
  };

  bodies.pq = () => {
    const a = S.active, note = pqSecurityNote(a, S.recovery);
    return `${note.weak ? `<div class="note bad"><b>Weak recovery.</b> ${esc(note.text)}</div>` : `<div class="note">${esc(note.text)}</div>`}${a.chainScope && a.chainScope !== ctx.NET.chainId ? `<div class="note warn">This key is scoped to chain ${a.chainScope}. Switch to that network to sign.</div>` : ''}<div class="note warn"><b>Key identity, not an onchain account.</b> No network configured here validates this key for transactions, so it cannot hold funds or send. Do not send assets to the identifier below.</div>
    <dl><dt>Scheme</dt><dd>${esc(describeAlg(a.alg))}</dd><dt>Key identifier (fingerprint)</dt><dd class="mono">${esc(a.address)}</dd><dt>Public key</dt><dd class="mono">${esc(a.publicKey.slice(0, 18))}… (${(a.publicKey.length - 2) / 2} bytes)</dd></dl>
    <div class="row"><button class="btn" data-act="pqSignForm">Sign a message</button><button class="btn ghost" data-act="pqVerifyForm">Verify</button></div><button class="btn ghost" data-act="copyPk">Copy public key</button>`;
  };
  A.copyPk = async (b) => { try { await navigator.clipboard.writeText(S.active.publicKey); b.textContent = 'Copied'; } catch (e) { b.textContent = 'Copy failed'; } };
  A.pqSignForm = () => modal(`<h2>Sign with ${esc(S.active.alg)}</h2><p>The signature commits to this network (chain ${ctx.NET.chainId}), this key and the signing purpose, so it cannot be replayed elsewhere. It is not an ECDSA signature and no website can request it.</p>
    <label for="pm">Message</label><textarea id="pm"></textarea><div class="err"></div><button class="btn" data-act="pqSign">Sign</button><button class="btn ghost" data-act="close">Close</button>`);
  A.pqSign = async (b) => {
    const msg = ctx.$('#pm').value; if (!msg) return setErr('Enter a message.');
    busy(b, true, 'Signing…');
    try {
      const ss = await getSess(); if (!ss) return ctx.lock();
      const a = S.active, keys = await resolveKeys(ss.s, a);
      const r = await signMessage(a, keys, msg, ctx.NET.chainId);
      const ok = pqVerify({ alg: a.alg, publicKey: fromHex(a.publicKey), signature: r.signature, purpose: 'personal_sign', chainId: ctx.NET.chainId, accountId: a.address, payload: msg });
      modal(`<h2>Signature</h2><dl><dt>Scheme</dt><dd>${esc(r.scheme)}</dd><dt>Self-check</dt><dd>${ok ? 'Verified against your public key' : 'FAILED'}</dd><dt>Signature (${(r.signature.length - 2) / 2} bytes)</dt></dl><textarea readonly>${esc(r.signature)}</textarea><button class="btn ghost" data-act="close">Close</button>`);
    } catch (e) { busy(b, false, 'Sign'); setErr(e.message); }
  };
  A.pqVerifyForm = () => modal(`<h2>Verify signature</h2><p>Checks a signature against this key, this network and the message.</p><label for="vm">Message</label><textarea id="vm"></textarea><label for="vs">Signature (0x…)</label><textarea id="vs"></textarea>
    <div class="err"></div><div id="vr"></div><button class="btn" data-act="pqVerify">Verify</button><button class="btn ghost" data-act="close">Close</button>`);
  A.pqVerify = () => {
    const a = S.active;
    const ok = pqVerify({ alg: a.alg, publicKey: fromHex(a.publicKey), signature: val('vs'), purpose: 'personal_sign', chainId: ctx.NET.chainId, accountId: a.address, payload: ctx.$('#vm').value });
    ctx.$('#vr').innerHTML = ok ? '<div class="note">Valid signature from this key.</div>' : '<div class="note bad">Invalid: wrong key, message, network or tampered signature.</div>';
  };

  bodies.smart = () => `<div class="note warn">${esc(ACCOUNT_TYPES.smart.blurb)}</div><button class="btn ghost" data-act="aaStatus">Check network support</button>`;
  A.aaStatus = async () => {
    modal('<h2>Smart-account status</h2><p>Checking ' + esc(ctx.NET.name) + '…</p>');
    const r = await probeAA(ctx.NET);
    modal(`<h2>Smart-account status</h2><p><b>${esc(ctx.NET.name)}:</b> ${esc(r.status === 'experimental' ? 'Experimental' : 'Unavailable')}</p><p>${esc(AA_STATUS_TEXT[r.status])}</p>
    <dl><dt>EntryPoint</dt><dd>${esc(r.entryPoint)}</dd><dt>Bundler</dt><dd>${esc(r.bundler)}</dd><dt>Account factory</dt><dd>${esc(r.factory)}</dd><dt>Paymaster / sponsorship</dt><dd>${esc(r.paymaster)}</dd></dl>
    ${r.reasons.map((x) => `<div class="note">${esc(x)}</div>`).join('')}<button class="btn ghost" data-act="close">Close</button>`);
  };
}
