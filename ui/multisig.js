// Multisig accounts: create, deploy/attach, propose, approve, execute. The contract is the authority:
// the wallet shows the owner set and threshold it reads from the chain, and only offers Execute when
// enough verified approvals exist. Nothing is deployed or sent without an explicit confirmation.
import { addAccount, updateAccount, setActiveAccount } from '../lib/accounts.js';
import { resolveKeys, sendTransaction } from '../lib/signers.js';
import { assertChain } from '../lib/rpc.js';
import { addActivity } from '../lib/activity.js';
import * as M from '../lib/multisig.js';

const KEY = 'qmsw.proposals';

export function register(ctx) {
  const { S, A, bodies, esc, short, val, setErr, busy, modal, closeModal, getSess, load, save } = ctx;
  const E = () => ethers;
  const chain = {};                                   // multisig id -> last verified onchain state
  const props = () => load(KEY) || {};
  const listFor = (id) => props()[id] || [];
  const putFor = (id, list) => save(KEY, { ...props(), [id]: list });
  const ms = () => S.active;
  const localEoas = () => S.accounts.filter((a) => a.type === 'eoa');
  const localOwners = (m) => localEoas().filter((a) => m.owners.some((o) => o.toLowerCase() === a.address.toLowerCase()));
  const fmtVal = (v) => E().utils.formatEther(v);

  // ---- Create ----
  A.msForm = () => modal(`<h2>New multisig account</h2><div class="note">A multisig is a contract on <b>${esc(ctx.NET.name)}</b> (chain ${ctx.NET.chainId}). Owners are ordinary wallet addresses. Funds move only when the threshold of owners approve. It is separate from the network you use: it lives on one chain.</div>
    <label for="ml">Label</label><input id="ml" value="Multisig ${S.accounts.filter((a) => a.type === 'multisig').length + 1}" maxlength="32">
    <label for="mo">Owner addresses (one per line, max ${M.MAX_OWNERS})</label><textarea id="mo" spellcheck="false">${esc(localEoas()[0]?.address || '')}\n</textarea>
    <label for="mt">Approvals required (threshold)</label><input id="mt" inputmode="numeric" value="2"><div class="err"></div>
    <button class="btn" data-act="msCreate">Create</button><button class="btn ghost" data-act="acctAddMenu">Back</button>`);
  A.msCreate = async () => {
    try {
      const owners = val('mo').split(/[\s,]+/).filter(Boolean), threshold = Number(val('mt'));
      const c = M.validateConfig(owners, threshold);
      const a = await addAccount({ type: 'multisig', label: val('ml') || 'Multisig', chainId: ctx.NET.chainId, owners: c.owners, threshold: c.threshold, contract: null });
      await setActiveAccount(a.id); closeModal(); await ctx.afterStateChange();
    } catch (e) { setErr(e.message); }
  };

  // ---- Home body ----
  bodies.multisig = () => {
    const m = ms(), onNet = m.chainId === ctx.NET.chainId, c = chain[m.id];
    const owners = `<dl><dt>Approvals required</dt><dd><b>${m.threshold} of ${m.owners.length}</b> ${c ? '(verified onchain)' : m.contract ? '(not yet verified onchain)' : '(configured, not deployed)'}</dd><dt>Owners</dt>${m.owners.map((o) => `<dd class="mono">${esc(o)}${localOwners(m).some((l) => l.address === o) ? ' <span class="badge b-eoa">this wallet</span>' : ''}</dd>`).join('')}</dl>`;
    if (!onNet) return `<div class="note warn">This multisig lives on chain ${m.chainId}. Switch to that network to use it.</div>${owners}<button class="btn ghost" data-act="netMenu">Switch network</button>`;
    if (!m.contract) return `<div class="note warn">Not deployed yet. Deploying creates the contract on ${esc(ctx.NET.name)} from one of your standard accounts and costs network fees.</div>${owners}
      <button class="btn" data-act="msDeployForm">Deploy contract</button><button class="btn ghost" data-act="msAttachForm">Attach an existing contract</button>`;
    const list = listFor(m.id).filter((p) => !c || p.nonce >= c.nonce);
    return `<p style="margin:14px 0 2px">Balance</p><div class="bal">${S.bal === null ? '…' : esc(S.bal)}<span>${esc(ctx.NET.symbol)}</span></div><p class="mono" style="margin:8px 0 0">${esc(m.contract)}</p>${owners}
    <div class="row"><button class="btn" data-act="msNewForm">New proposal</button><button class="btn ghost" data-act="msImportForm">Import</button></div>
    ${list.length ? '<h2 style="margin-top:16px">Pending</h2>' + list.map((p) => proposalCard(m, p)).join('') : '<p style="margin-top:12px">No pending proposals.</p>'}`;
  };
  function proposalCard(m, p) {
    const st = M.approvalStatus(m, p);
    return `<div class="card inner"><b>${p.data === '0x' ? 'Send ' + fmtVal(p.value) + ' ' + esc(ctx.NET.symbol) : 'Contract call'}</b> to <span class="mono">${esc(short(p.to))}</span>${p.note ? `<br><span class="mut">${esc(p.note)}</span>` : ''}
    <div class="prog"><i style="width:${Math.min(100, st.count / m.threshold * 100)}%"></i></div><span class="mut small">${st.count} of ${m.threshold} approvals${st.ready ? ' · ready to execute' : ''}</span>
    <div class="row"><button class="pill" data-act="msApproveForm" data-p="${esc(p.id)}">Approve</button><button class="pill" data-act="msCopy" data-p="${esc(p.id)}">Copy</button><button class="pill" data-act="msExecForm" data-p="${esc(p.id)}" ${st.ready ? '' : 'disabled'}>Execute</button><button class="pill" data-act="msDrop" data-p="${esc(p.id)}">Delete</button></div></div>`;
  }
  const findP = (id) => listFor(ms().id).find((p) => p.id === id);
  const replaceP = (np) => putFor(ms().id, listFor(ms().id).map((p) => (p.id === np.id ? np : p)));

  // ---- Onchain sync after each refresh ----
  ctx.afterRefresh = async () => {
    const m = ms(); if (!m || m.type !== 'multisig' || !m.contract || m.chainId !== ctx.NET.chainId || ctx.S.netStatus !== 'ok') return;
    try {
      const c = await M.readOnchain(ctx.P, m); chain[m.id] = c;
      const changed = c.threshold !== m.threshold || c.owners.length !== m.owners.length || c.owners.some((o) => !m.owners.includes(o));
      if (changed) { S.active = await updateAccount(m.id, { owners: c.owners, threshold: c.threshold }); S.accounts = S.accounts.map((a) => (a.id === m.id ? S.active : a)); }
      if (S.view === 'home') ctx.render();
    } catch (e) { delete chain[m.id]; }
  };

  // ---- Deploy / attach ----
  A.msDeployForm = () => {
    const m = ms(), eoas = localEoas();
    modal(`<h2>Deploy multisig</h2><dl><dt>Network</dt><dd>${esc(ctx.NET.name)} (chain ${ctx.NET.chainId})</dd><dt>Owners</dt>${m.owners.map((o) => `<dd class="mono">${esc(o)}</dd>`).join('')}<dt>Approvals required</dt><dd><b>${m.threshold} of ${m.owners.length}</b></dd></dl>
    <label for="dp">Pay fees from</label><select id="dp">${eoas.map((a) => `<option value="${esc(a.id)}">${esc(a.label)} (${esc(short(a.address))})</option>`).join('')}</select>
    <div class="note warn">Owners and threshold are fixed at deployment. The contract is unaudited community code. Use test funds only.</div><div class="err"></div>
    <button class="btn" data-act="msDeploy">Deploy contract</button><button class="btn ghost" data-act="close">Cancel</button>`);
  };
  A.msDeploy = async (b) => {
    busy(b, true, 'Deploying…');
    try {
      const m = ms(), payer = S.accounts.find((a) => a.id === ctx.$('#dp').value), ss = await getSess(); if (!ss) return ctx.lock();
      await assertChain(ctx.NET, { maxAgeMs: 0 });
      const keys = await resolveKeys(ss.s, payer), tx = M.deployTx(m.owners, m.threshold);
      const gas = (await ctx.P.estimateGas({ from: payer.address, data: tx.data })).mul(120).div(100);
      const sent = await sendTransaction(payer, keys, ctx.P, { data: tx.data, gasLimit: gas, chainId: ctx.NET.chainId });
      addActivity(ctx.NET.chainId, { hash: sent.hash, to: 'multisig deploy', amt: '0', status: 'pending', ts: Date.now() });
      const rc = await sent.wait(1);
      await updateAccount(m.id, { contract: rc.contractAddress, deployTx: sent.hash });
      closeModal(); await ctx.afterStateChange();
    } catch (e) { busy(b, false, 'Deploy contract'); setErr('Deployment failed: ' + String(e.reason || e.message).slice(0, 140)); }
  };
  A.msAttachForm = () => modal(`<h2>Attach existing contract</h2><p>Enter the address of a QPouchMultisig already deployed on ${esc(ctx.NET.name)}. QPouch reads its owners and threshold from the chain.</p><label for="ma">Contract address</label><input id="ma" spellcheck="false"><div class="err"></div><button class="btn" data-act="msAttach">Verify &amp; attach</button><button class="btn ghost" data-act="close">Cancel</button>`);
  A.msAttach = async (b) => {
    busy(b, true, 'Reading…');
    try {
      const addr = E().utils.getAddress(val('ma')), cand = { ...ms(), contract: addr }, c = await M.readOnchain(ctx.P, cand);
      await updateAccount(ms().id, { contract: addr, owners: c.owners, threshold: c.threshold }); closeModal(); await ctx.afterStateChange();
    } catch (e) { busy(b, false, 'Verify & attach'); setErr(String(e.message).slice(0, 140)); }
  };

  // ---- Proposals ----
  A.msNewForm = () => modal(`<h2>New proposal</h2><label for="pk">Action</label><select id="pk"><option value="send">Send native currency or call a contract</option><option value="add">Add owner</option><option value="remove">Remove owner</option><option value="thr">Change threshold</option></select>
    <label for="p1">Recipient / owner address (not used for threshold)</label><input id="p1" spellcheck="false"><label for="p2">Amount (${esc(ctx.NET.symbol)}) or new threshold</label><input id="p2" inputmode="decimal" placeholder="0.0">
    <label for="p3">Calldata (optional, send only)</label><input id="p3" placeholder="0x" spellcheck="false"><label for="p4">Note (optional)</label><input id="p4" maxlength="140"><div class="err"></div>
    <button class="btn" data-act="msNew">Create proposal</button><button class="btn ghost" data-act="close">Cancel</button>`);
  A.msNew = async (b) => {
    busy(b, true, 'Creating…');
    try {
      const m = ms(), c = await M.readOnchain(ctx.P, m), kind = ctx.$('#pk').value, iface = M.multisigInterface(), a1 = val('p1'), a2 = val('p2');
      let to = a1, value = '0', data = '0x';
      if (kind === 'send') { value = E().utils.parseEther(a2 || '0').toString(); data = val('p3') || '0x'; }
      else { to = m.contract; data = kind === 'add' ? iface.encodeFunctionData('addOwner', [a1]) : kind === 'remove' ? iface.encodeFunctionData('removeOwner', [a1]) : iface.encodeFunctionData('changeThreshold', [Number(a2)]); }
      const p = M.newProposal({ ...m, owners: c.owners }, { to, value, data, nonce: c.nonce, note: val('p4') });
      putFor(m.id, [p, ...listFor(m.id)]); closeModal(); ctx.render();
    } catch (e) { busy(b, false, 'Create proposal'); setErr(String(e.reason || e.message).slice(0, 140)); }
  };
  A.msDrop = (b) => { putFor(ms().id, listFor(ms().id).filter((p) => p.id !== b.dataset.p)); ctx.render(); };
  A.msCopy = async (b) => { try { await navigator.clipboard.writeText(M.exportProposal(findP(b.dataset.p))); b.textContent = 'Copied'; } catch (e) { b.textContent = 'Failed'; } };
  A.msImportForm = () => modal(`<h2>Import proposal</h2><p>Paste proposal data from a co-owner. Approvals are re-verified here; invalid ones are dropped. If you already have this proposal, signatures are merged.</p><textarea id="mi" spellcheck="false"></textarea><div class="err"></div><button class="btn" data-act="msImport">Import</button><button class="btn ghost" data-act="close">Cancel</button>`);
  A.msImport = async () => {
    try {
      const m = ms(), c = await M.readOnchain(ctx.P, m), inc = M.importProposal({ ...m, owners: c.owners }, ctx.$('#mi').value);
      const cur = findP(inc.id); let merged = cur || { ...inc, approvals: [] };
      for (const a of inc.approvals) { try { merged = M.addApproval({ ...m, owners: c.owners }, merged, a.owner, a.signature); } catch (e) { /* duplicate or invalid: skip */ } }
      putFor(m.id, [merged, ...listFor(m.id).filter((p) => p.id !== merged.id)]); closeModal(); ctx.render();
    } catch (e) { setErr(String(e.message).slice(0, 140)); }
  };
  const details = (p) => `<dl><dt>Multisig</dt><dd class="mono">${esc(p.contract)}</dd><dt>Network</dt><dd>${esc(ctx.NET.name)} (chain ${p.chainId})</dd><dt>To</dt><dd class="mono">${esc(p.to)}</dd><dt>Amount</dt><dd><b>${fmtVal(p.value)} ${esc(ctx.NET.symbol)}</b></dd><dt>Calldata</dt><dd class="mono">${esc(p.data.length > 140 ? p.data.slice(0, 138) + '…' : p.data)}</dd><dt>Nonce</dt><dd>${p.nonce}</dd></dl>`;
  A.msApproveForm = (b) => {
    const m = ms(), p = findP(b.dataset.p), st = M.approvalStatus(m, p);
    const opts = localOwners(m).filter((a) => !st.approvals.some((x) => x.owner.toLowerCase() === a.address.toLowerCase()));
    modal(`<h2>Review &amp; approve</h2>${details(p)}<div class="note">Your approval authorises exactly this action, on this chain and contract, once. Owners: ${m.owners.length}, required: ${m.threshold}.</div><div class="err"></div>
      ${opts.length ? opts.map((a) => `<button class="btn" data-act="msApprove" data-p="${esc(p.id)}" data-a="${esc(a.id)}">Approve as ${esc(a.label)}</button>`).join('') : '<p>None of your accounts in this wallet can still approve this proposal. Share it with the other owners.</p>'}<button class="btn ghost" data-act="close">Cancel</button>`);
  };
  A.msApprove = async (b) => {
    busy(b, true, 'Signing…');
    try {
      const m = ms(), p = findP(b.dataset.p), acc = S.accounts.find((a) => a.id === b.dataset.a), ss = await getSess(); if (!ss) return ctx.lock();
      if (m.chainId !== ctx.NET.chainId) throw new Error('Switch to the multisig network first.');
      const c = await M.readOnchain(ctx.P, m); if (c.nonce !== p.nonce) throw new Error('This proposal is stale: the multisig nonce has moved on.');
      const keys = await resolveKeys(ss.s, acc);
      replaceP(await M.signApproval({ ...m, owners: c.owners }, p, keys.wallet)); closeModal(); ctx.render();
    } catch (e) { busy(b, false, 'Approve'); setErr(String(e.message).slice(0, 140)); }
  };
  A.msExecForm = (b) => {
    const m = ms(), p = findP(b.dataset.p), st = M.approvalStatus(m, p);
    modal(`<h2>Execute</h2>${details(p)}<dl><dt>Approvals</dt><dd><b>${st.count} of ${m.threshold}</b> from ${st.approvals.map((a) => esc(short(a.owner))).join(', ')}</dd></dl>
      <label for="ex">Pay fees from</label><select id="ex">${localEoas().map((a) => `<option value="${esc(a.id)}">${esc(a.label)} (${esc(short(a.address))})</option>`).join('')}</select><div class="err"></div>
      <button class="btn" data-act="msExec" data-p="${esc(p.id)}">Execute now</button><button class="btn ghost" data-act="close">Cancel</button>`);
  };
  A.msExec = async (b) => {
    busy(b, true, 'Executing…');
    try {
      const m = ms(), p = findP(b.dataset.p), payer = S.accounts.find((a) => a.id === ctx.$('#ex').value), ss = await getSess(); if (!ss) return ctx.lock();
      await assertChain(ctx.NET, { maxAgeMs: 0 });
      const c = await M.readOnchain(ctx.P, m), live = { ...m, owners: c.owners, threshold: c.threshold };
      if (c.nonce !== p.nonce) throw new Error('This proposal is stale: the multisig nonce has moved on.');
      const call = M.buildExecute(live, p);                       // refuses below threshold, re-verifies every signature
      const keys = await resolveKeys(ss.s, payer);
      const gas = (await ctx.P.estimateGas({ from: payer.address, to: call.to, data: call.data })).mul(120).div(100); // throws if the contract would reject it
      const sent = await sendTransaction(payer, keys, ctx.P, { to: call.to, data: call.data, gasLimit: gas, chainId: ctx.NET.chainId });
      addActivity(ctx.NET.chainId, { hash: sent.hash, to: p.to, amt: fmtVal(p.value), status: 'pending', ts: Date.now() });
      putFor(m.id, listFor(m.id).filter((x) => x.id !== p.id)); closeModal(); ctx.render(); sent.wait(1).then(ctx.refresh, ctx.refresh);
    } catch (e) { busy(b, false, 'Execute now'); setErr(String(e.reason || e.message).slice(0, 160)); }
  };
}
