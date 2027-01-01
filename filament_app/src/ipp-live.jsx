// src/ipp-live.jsx — Providers screen, live escrow mode.
// The Balances tab reads this wallet's real escrows through window.filamentEscrow (backend.jsx → HTTP
// /escrow/* or Tauri *_escrow* commands) whenever a Filament backend answers. Held payments show their
// state and at-risk alert, the offer the payer hands the merchant, and the merchant's own check of it
// (ipp_api::merchant_check) before "Confirm delivery". Providers browse /sam/slots while live;
// Payments list held escrow payments; Incoming/Accept use the local merchant inbox / agreements.
// Live balance shape = mock balance shape (IppBalanceCard renders both) plus `live: true`.

// Default fee for a recovery spend; the node refuses it if below its TX-12 floor.
const IPP_RECOVERY_FEE_ATOMS = 10_000;
// ippLiveBalance / useIppPrepaidBalances live in ipp-shared.jsx (wallet summary + Providers).

function ippDownloadJson(name, obj) {
  try {
    const url = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return true;
  } catch { return false; }
}

function ippDownloadText(name, text) {
  try {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: name });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return true;
  } catch { return false; }
}

async function ippCopyOffer(offer, toast) {
  const text = JSON.stringify(offer);
  try { await navigator.clipboard.writeText(text); toast(tr('offer.copied'), 'ok'); return; }
  catch { /* no clipboard permission: save a file instead */ }
  if (ippDownloadText('payment-offer.json', text)) toast(tr('ipp.copy.savedFile'), 'ok');
  else toast(tr('ipp.copy.failed'), 'err');
}

/// Export every escrow policy and save it as a file. Returns true when saved.
async function ippBackupPolicies(toast) {
  const r = await window.filamentEscrow.exportBackup();
  if (!r.ok) { toast(tr('ipp.backup.failed', { error: r.error ? trServer(r.error) : tr('server.offline') }), 'err'); return false; }
  const name = `filament-escrow-backup-${new Date().toISOString().slice(0, 10)}.json`;
  if (!ippDownloadJson(name, r.data)) { toast(tr('ipp.backup.notSaved'), 'err'); return false; }
  toast(tr('ipp.backup.saved', { name }), 'ok');
  return true;
}

function IppLiveBanner({ error }) {
  return (
    <div className="ipp-banner" role="note">
      <span aria-hidden="true"><Icon name="info" size={16} /></span>
      <span>{trRich('ipp.live.banner')}
        {error ? ` ${tr('offer.refreshFailed', { error: trServer(error) })}` : ''}</span>
    </div>
  );
}

// POL-5 / POL-6: stale / entitlement banner; ready curated pack shows spotlight size only.
function IppSamPolicyBanner({ toast }) {
  const api = window.filamentSamPolicy;
  const [st, setSt] = React.useState(null);
  const [busy, setBusy] = React.useState(false);
  const load = React.useCallback(async () => {
    if (!api) return;
    const r = await api.status();
    if (r.ok) setSt(r.data);
    else if (!r.offline) setSt({ state: 'error', error: r.error });
  }, [api]);
  React.useEffect(() => { load(); }, [load]);
  if (!api || !st) return null;
  if (st.state === 'misconfigured') {
    return (
      <div className="ipp-banner ipp-banner-warn" role="alert">
        <span aria-hidden="true"><Icon name="alert" size={16} /></span>
        <span>{tr('ipp.pol.invalid', { error: trServer(st.error) })}</span>
      </div>
    );
  }
  if (!st.channel_active) return null;
  const refresh = async () => {
    setBusy(true);
    const r = await api.refresh();
    setBusy(false);
    if (!r.ok) {
      setSt(s => ({ ...(s || {}), state: r.data?.state === 'entitlement' ? 'entitlement' : 'error', error: r.error }));
      toast?.(trServer(r.error) || tr('ipp.pol.refreshFailed'), 'err');
      return;
    }
    setSt(r.data);
    if (r.data?.state === 'ready') {
      const pe = r.data.escrow_open?.policy_epoch;
      const n = Array.isArray(r.data.allow_slots) ? r.data.allow_slots.length : 0;
      toast?.(
        pe != null
          ? (n ? tr('ipp.pol.adoptedPack', { pack: r.data.pack || tr('ipp.pol.issuer'), epoch: pe, n }) : tr('ipp.pol.adoptedEpoch', { epoch: pe }))
          : tr('ipp.pol.adopted'),
        'ok',
      );
    } else {
      toast?.(tr('ipp.pol.stillStale'), 'err');
    }
  };
  if (st.state === 'ready' && st.curated_allow) {
    const n = Array.isArray(st.allow_slots) ? st.allow_slots.length : 0;
    const issuer = (st.issuer_ids && st.issuer_ids[0]) || tr('ipp.pol.issuer');
    return (
      <div className="ipp-banner" role="status">
        <span aria-hidden="true"><Icon name="info" size={16} /></span>
        <span>{trRich('ipp.pol.subscribed', { pack: st.pack || tr('common.notAvailable'), issuer })}
          {n ? ` · ${tr('ipp.pol.spotlight', { n })}` : ''}
          {st.entitlement_configured ? '' : ` · ${tr('ipp.pol.noToken')}`}</span>
      </div>
    );
  }
  if (st.state !== 'stale' && st.state !== 'error' && st.state !== 'entitlement') return null;
  const epoch = st.trusted_epoch ?? st.escrow_open?.trusted_epoch;
  const msg = st.state === 'entitlement'
    ? (trServer(st.error) || tr('ipp.pol.entitlement', { pack: st.pack || tr('common.notAvailable') }))
    : (trServer(st.escrow_open?.message)
      || trServer(st.error)
      || (epoch != null
        ? tr('ipp.pol.needed', { epoch })
        : tr('ipp.pol.missing')));
  return (
    <div className="ipp-banner ipp-banner-warn" role="status">
      <span aria-hidden="true"><Icon name="alert" size={16} /></span>
      <span>{tr('ipp.pol.blocked', { reason: msg })}</span>
      <button type="button" className="toolbtn" disabled={busy || !st.urls_configured} onClick={refresh}>
        {busy ? tr('ipp.refreshing') : tr('ipp.pol.refresh')}
      </button>
    </div>
  );
}
window.IppSamPolicyBanner = IppSamPolicyBanner;

// Desktop hot key bar (Tauri): create / unlock / lock the key escrow signing uses.
function IppHotKeyBar({ toast, onChange }) {
  const hk = window.filamentHotKey;
  const [st, setSt] = React.useState(null);
  const [pw, setPw] = React.useState('');
  const [pw2, setPw2] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [newPw, setNewPw] = React.useState('');
  const [newPw2, setNewPw2] = React.useState('');
  const [backupText, setBackupText] = React.useState('');
  const [backupName, setBackupName] = React.useState('');
  const id = React.useId();
  const refresh = React.useCallback(async () => { const r = await hk.status(); if (r.ok) setSt(r.data); }, [hk]);
  React.useEffect(() => { if (hk?.available) refresh(); }, [hk, refresh]);
  if (!hk?.available || !st) return null;

  const run = async (fn, okText) => {
    setBusy(true);
    const r = await fn();
    setBusy(false); setPw(''); setPw2(''); setNewPw(''); setNewPw2('');
    if (!r.ok) { toast(trServer(r.error), 'err'); return; }
    setSt(r.data); toast(okText, 'ok'); onChange?.();
  };
  // IPP-HOTKEY-2: save the encrypted key file. The password stays with the owner, not in the file.
  const exportBackup = async () => {
    setBusy(true);
    const r = await hk.exportBackup(pw);
    setBusy(false); setPw('');
    if (!r.ok) { toast(tr('ipp.backup.failed', { error: trServer(r.error) }), 'err'); return; }
    const name = `filament-hot-key-backup-${new Date().toISOString().slice(0, 10)}.json`;
    if (ippDownloadText(name, r.data)) toast(tr('ipp.key.saved', { name }), 'ok');
    else toast(tr('ipp.backup.notSaved'), 'err');
  };
  const pickBackup = (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    f.text().then(t => { setBackupText(t); setBackupName(f.name); }).catch(() => toast(tr('ipp.key.readFailed'), 'err'));
  };
  const short = st.pubkey_hex ? `${st.pubkey_hex.slice(0, 10)}…${st.pubkey_hex.slice(-6)}` : '';

  return (
    <div className="ipp-hotkey ipp-live-surface" role="group" aria-label={tr('ipp.key.title')}>
      <div className="ipp-live-status" role="status">
        <span aria-hidden="true"><Icon name="lock" size={14} /></span>
        <span className="ipp-live-status-label">{tr('ipp.key.title')}</span>
        <Pill kind={!st.exists ? 'neutral' : st.unlocked ? 'ok' : 'warn'}>{!st.exists ? tr('ipp.key.none') : st.unlocked ? tr('ipp.key.unlockedState') : tr('ipp.key.lockedState')}</Pill>
        {short && <span className="mono ipp-break">{short}</span>}
      </div>
      {!st.exists && (
        <>
          <div className="hint">{tr('ipp.key.needed')}</div>
          <div className="ipp-live-field-grid">
            <div className="field">
              <label htmlFor={`${id}-p1`}>{tr('ipp.key.newPassword')}</label>
              <input id={`${id}-p1`} type="password" placeholder={tr('ipp.key.newPasswordHint')} value={pw} onChange={e => setPw(e.target.value)} autoComplete="new-password" />
            </div>
            <div className="field">
              <label htmlFor={`${id}-p2`}>{tr('ipp.key.repeat')}</label>
              <input id={`${id}-p2`} type="password" placeholder={tr('ipp.key.repeatHint')} value={pw2} onChange={e => setPw2(e.target.value)} autoComplete="new-password" />
            </div>
          </div>
          <div className="ipp-live-actions">
            <button type="button" className="toolbtn primary" disabled={busy || pw.length < 8 || pw !== pw2}
                    onClick={() => run(() => hk.create(pw), tr('ipp.key.created'))}>{tr('ipp.key.create')}</button>
          </div>
          <details className="ipp-hotkey-tools ipp-live-secondary">
            <summary>{tr('ipp.key.restoreOpen')}</summary>
            <div className="ipp-live-section">
              <div className="ipp-live-field-grid">
                <div className="field">
                  <label htmlFor={`${id}-bf`}>{tr('ipp.key.file')}</label>
                  <input id={`${id}-bf`} type="file" accept="application/json,.json" onChange={pickBackup} />
                </div>
                <div className="field">
                  <label htmlFor={`${id}-rp`}>{tr('ipp.key.filePassword')}</label>
                  <input id={`${id}-rp`} type="password" placeholder={tr('ipp.key.filePasswordHint')} value={pw} onChange={e => setPw(e.target.value)} autoComplete="current-password" />
                </div>
              </div>
              <div className="ipp-live-actions">
                <button type="button" className="toolbtn primary" disabled={busy || !backupText || !pw}
                        onClick={() => run(() => hk.restoreBackup(backupText, pw), tr('ipp.key.restored', { name: backupName }))}>{tr('ipp.key.restore')}</button>
              </div>
            </div>
          </details>
        </>
      )}
      {st.exists && !st.unlocked && (
        <form className="ipp-hotkey-form" onSubmit={e => { e.preventDefault(); run(() => hk.unlock(pw), tr('ipp.key.unlockedToast')); }}>
          <div className="hint">{trRich('ipp.key.isLocked', { key: short })}</div>
          <div className="ipp-live-field-grid">
            <div className="field">
              <label htmlFor={`${id}-pw`}>{tr('acct.password')}</label>
              <input id={`${id}-pw`} type="password" placeholder={tr('acct.password')} value={pw} onChange={e => setPw(e.target.value)} autoComplete="current-password" />
            </div>
          </div>
          <div className="ipp-live-actions">
            <button type="submit" className="toolbtn primary" disabled={busy || !pw}>{busy ? tr('ipp.key.unlocking') : tr('acct.unlock')}</button>
          </div>
        </form>
      )}
      {st.exists && st.unlocked && (
        <>
          <div className="hint">{trRich('ipp.key.isUnlocked', { key: short })}</div>
          <div className="ipp-live-actions">
            <button type="button" className="toolbtn ghost" disabled={busy} onClick={() => run(() => hk.lock(), tr('ipp.key.lockedToast'))}>{tr('acct.lock')}</button>
          </div>
        </>
      )}

      {st.exists && (
        <details className="ipp-hotkey-tools ipp-live-secondary">
          <summary>{tr('ipp.key.manage')}</summary>
          <div className="ipp-live-section">
            <p className="hint">{tr('ipp.key.backupIs')}</p>
            <div className="alert-banner warn">
              <span aria-hidden="true"><Icon name="alert" size={14} /></span>
              <div className="body">{tr('ipp.key.backupWarn')}</div>
            </div>
            <div className="ipp-live-field-grid">
              <div className="field">
                <label htmlFor={`${id}-cp`}>{tr('ipp.key.current')}</label>
                <input id={`${id}-cp`} type="password" placeholder={tr('ipp.key.current')} value={pw} onChange={e => setPw(e.target.value)} autoComplete="current-password" />
              </div>
            </div>
            <div className="ipp-live-actions">
              <button type="button" className="toolbtn" disabled={busy || !pw} onClick={exportBackup}>{tr('ipp.key.save')}</button>
            </div>
            <div className="ipp-live-field-grid">
              <div className="field">
                <label htmlFor={`${id}-n1`}>{tr('ipp.key.newPassword')}</label>
                <input id={`${id}-n1`} type="password" placeholder={tr('ipp.key.newPasswordHint')} value={newPw} onChange={e => setNewPw(e.target.value)} autoComplete="new-password" />
              </div>
              <div className="field">
                <label htmlFor={`${id}-n2`}>{tr('ipp.key.repeatNew')}</label>
                <input id={`${id}-n2`} type="password" placeholder={tr('ipp.key.repeatHint')} value={newPw2} onChange={e => setNewPw2(e.target.value)} autoComplete="new-password" />
              </div>
            </div>
            <div className="ipp-live-actions">
              <button type="button" className="toolbtn" disabled={busy || !pw || newPw.length < 8 || newPw !== newPw2}
                      onClick={() => run(() => hk.changePassword(pw, newPw), tr('ipp.key.changed'))}>{tr('ipp.key.change')}</button>
            </div>
          </div>
        </details>
      )}
    </div>
  );
}

// Focus trap, Escape and focus return for the live dialogs (same behaviour as IppOpenDialog).
function useIppModal(dialogRef, firstRef, returnFocusRef, onClose, deps) {
  React.useEffect(() => { (firstRef.current || dialogRef.current)?.focus(); }, deps);
  React.useEffect(() => {
    const opener = returnFocusRef?.current || document.activeElement;
    return () => { if (opener?.isConnected && typeof opener.focus === 'function') opener.focus(); };
  }, [returnFocusRef]);
  React.useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); }
      if (e.key !== 'Tab' || !dialogRef.current) return;
      const focusable = Array.from(dialogRef.current.querySelectorAll(
        'button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )).filter(el => el.getClientRects().length > 0);
      const first = focusable[0], last = focusable[focusable.length - 1];
      if (!first) { e.preventDefault(); return; }
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
}

// ── Open (live): store the policy, back it up, then fund from the Wallet view ─

function IppLiveOpenDialog({ tips, onClose, onOpened, toast, returnFocusRef, initialSlot }) {
  const shardIds = Object.keys(tips?.shards || {}).map(Number).sort((a, b) => a - b);
  const [label, setLabel] = React.useState('');
  // SAM slot → proven address (preferred). Paste is advanced / manual only.
  const [providerSlot, setProviderSlot] = React.useState(
    initialSlot != null && initialSlot !== '' ? String(initialSlot) : '',
  );
  const [providerKey, setProviderKey] = React.useState('');
  const [showPaste, setShowPaste] = React.useState(false);
  // POL-3: advanced escape from the issuer's client policy (deny / allow / epoch gate).
  const [bypassPolicy, setBypassPolicy] = React.useState(false);
  const [policySt, setPolicySt] = React.useState(null);
  const [policyBusy, setPolicyBusy] = React.useState(false);
  const [chain, setChain] = React.useState(shardIds.length ? String(shardIds[0]) : 'null');
  const isBeacon = chain === 'null';
  const shardId = isBeacon ? null : Number(chain);
  const tip = ippTip(tips, isBeacon, shardId);
  const [lock, setLock] = React.useState(2_000);
  // IPP-MSG-1: with an endpoint the provider is asked to open the balance (it answers with H and a
  // session); without one only the policy is stored, as before.
  const [endpoint, setEndpoint] = React.useState('');
  const [amount, setAmount] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [opened, setOpened] = React.useState(null);
  const id = React.useId();
  const dialogRef = React.useRef(null);
  const firstRef = React.useRef(null);
  useIppModal(dialogRef, firstRef, returnFocusRef, onClose, [opened]);
  React.useEffect(() => {
    const api = window.filamentSamPolicy;
    if (!api) return;
    api.status().then(r => { if (r.ok) setPolicySt(r.data); });
  }, []);
  const policyStale = policySt?.channel_active && policySt?.state === 'stale';

  const slotTrim = providerSlot.trim();
  const slotOk = slotTrim !== '' && /^\d+$/.test(slotTrim) && Number(slotTrim) >= 2 && Number(slotTrim) <= 32767;
  const keyOk = /^(0x)?[0-9a-fA-F]{64}$/.test(providerKey.trim());
  const identityOk = slotOk || keyOk;
  const unlockH = tip == null ? null : tip + Number(lock);
  // Slot alone can open via IPP when the published SAM meta carries the endpoint (P2-FILAMENT-1).
  const viaProvider = endpoint.trim() !== '' || slotOk;
  const amountOk = !viaProvider || Number(amount) > 0;
  // Policy-only open sets H from this wallet's tip: refuse until the node has reported one.
  const tipOk = viaProvider || unlockH != null;
  const submit = async () => {
    setBusy(true); setError('');
    const slot = slotOk ? Number(slotTrim) : undefined;
    const pk = keyOk ? providerKey.trim().replace(/^0x/, '') : '';
    const r = viaProvider
      ? await window.filamentIpp.open({
          provider_url: endpoint.trim(),
          provider_pk_hex: pk,
          provider_slot_id: slot,
          provider_label: label.trim(),
          shard_id: shardId, amount_atoms: Math.round(Number(amount) * IPP_ATOMS), slots: 1, lock_blocks: Number(lock),
          bypass_sam_policy: bypassPolicy,
        })
      : await window.filamentEscrow.open({
          provider_pk_hex: pk,
          provider_slot_id: slot,
          unlock_height: unlockH, shard_id: shardId, provider_label: label.trim(),
          bypass_sam_policy: bypassPolicy,
        });
    setBusy(false);
    if (!r.ok) { setError(trServer(r.error) || tr('server.offline')); return; }
    setOpened(r.data);
    onOpened();
  };

  return (
    <div className="ipp-overlay" onMouseDown={e => { if (e.target === e.currentTarget && !busy) onClose(); }}>
      <div className="ipp-dialog card ipp-live-dialog" ref={dialogRef} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={`${id}-h`}>
        <div className="contact-form-head ipp-dialog-head">
          <h3 id={`${id}-h`}>{tr('ipp.lopen.title')}</h3>
          <button type="button" className="toolbtn ghost" onClick={onClose} aria-label={tr('common.close')}><Icon name="close" size={14} /></button>
        </div>
        {!opened ? (
          <div className="ipp-form">
            <div className="hint" role="note">
              {trRich('ipp.lopen.s0')}
            </div>
            {policyStale && (
              <div className="ipp-warn" role="status">
                <span aria-hidden="true"><Icon name="alert" size={14} /></span>
                <span>{trServer(policySt.escrow_open?.message) || tr('ipp.pol.needed', { epoch: policySt.trusted_epoch })}</span>
                <button type="button" className="toolbtn" disabled={policyBusy || !policySt.urls_configured}
                        onClick={async () => {
                          setPolicyBusy(true);
                          const r = await window.filamentSamPolicy.refresh();
                          setPolicyBusy(false);
                          if (r.ok) setPolicySt(r.data);
                          else toast?.(trServer(r.error) || tr('ipp.pol.refreshFailed'), 'err');
                        }}>
                  {policyBusy ? tr('ipp.refreshing') : tr('ipp.pol.refresh')}
                </button>
              </div>
            )}
            <div className="field">
              <label htmlFor={`${id}-label`}>{tr('ipp.lopen.name')}</label>
              <input id={`${id}-label`} ref={firstRef} dir="auto" value={label} onChange={e => setLabel(e.target.value)} placeholder={tr('ipp.lopen.nameHint')} />
            </div>
            <div className="field">
              <label htmlFor={`${id}-slot`}>{tr('ipp.samSlot')}</label>
              <input id={`${id}-slot`} className="mono" value={providerSlot} aria-invalid={!!slotTrim && !slotOk}
                     aria-describedby={`${id}-slot-hint`} onChange={e => setProviderSlot(e.target.value)} placeholder="e.g. 1204" />
              <div id={`${id}-slot-hint`} className="hint">{tr('ipp.lopen.slotHint')}</div>
            </div>
            <details className="ipp-live-secondary" open={showPaste || (!slotOk && !!providerKey)} onToggle={e => setShowPaste(e.target.open)}>
              <summary>{tr('ipp.lopen.paste')}</summary>
              <div className="field">
                <label htmlFor={`${id}-key`}>{tr('ipp.lopen.key')}</label>
                <input id={`${id}-key`} className="mono" value={providerKey} aria-invalid={!!providerKey && !keyOk}
                       aria-describedby={`${id}-key-hint`} onChange={e => setProviderKey(e.target.value)} placeholder={tr('ipp.lopen.keyHint')} />
                <div id={`${id}-key-hint`} className="hint">{tr('ipp.lopen.pasteHint')}</div>
              </div>
              <label className="ipp-check">
                <input type="checkbox" checked={bypassPolicy} onChange={e => setBypassPolicy(e.target.checked)} />
                {tr('ipp.lopen.bypass')}
              </label>
              <div className="hint">{tr('ipp.lopen.bypassHint')}</div>
            </details>
            <div className="field">
              <label htmlFor={`${id}-ep`}>{tr('ipp.agr.endpoint')}</label>
              <input id={`${id}-ep`} className="mono" value={endpoint} aria-describedby={`${id}-ep-hint ${id}-mode`}
                     onChange={e => setEndpoint(e.target.value)} placeholder="https://provider.example" />
              <div id={`${id}-mode`} className="ipp-live-mode" role="status">
                <span aria-hidden="true"><Icon name="info" size={14} /></span>
                <span>{viaProvider ? (endpoint.trim() ? tr('ipp.lopen.modeProvider') : tr('ipp.lopen.modeMeta')) : tr('ipp.lopen.modePolicy')}</span>
              </div>
              <div id={`${id}-ep-hint`} className="hint">{tr('ipp.lopen.endpointHint')}</div>
            </div>
            {viaProvider && (
              <div className="field">
                <label htmlFor={`${id}-amt`}>{tr('ipp.amountIn', { unit: ippUnit(isBeacon) })}</label>
                <input id={`${id}-amt`} type="number" min={0} step="any" value={amount} onChange={e => setAmount(e.target.value)} />
              </div>
            )}
            <div className="field">
              <label htmlFor={`${id}-chain`}>{tr('ipp.chain')}</label>
              <select id={`${id}-chain`} value={chain} onChange={e => setChain(e.target.value)}>
                <option value="null">{tr('common.beacon')}</option>
                {shardIds.map(s => <option key={s} value={String(s)}>{shardLabel(s)}</option>)}
              </select>
            </div>
            <div className="field">
              <label htmlFor={`${id}-lock`}>{tr('ipp.open.lock')}</label>
              <input id={`${id}-lock`} type="number" min={145} value={lock} aria-describedby={`${id}-lock-hint`}
                     onChange={e => setLock(Number(e.target.value))} />
              <div id={`${id}-lock-hint`} className="hint">{tr(viaProvider ? 'ipp.lopen.lockProvider' : unlockH == null ? 'ipp.lopen.lockUnknown' : 'ipp.lopen.lockAt',
                { height: `#${fmtHeight(unlockH)}`, time: ippBlocksToText(lock, isBeacon) })} {tr('ipp.lopen.room', { n: 144 })}</div>
            </div>
            {error && <div className="alert-banner bad" role="alert"><span aria-hidden="true"><Icon name="alert" size={14} /></span><div className="body ipp-break">{error}</div></div>}
            <div className="cnt-form-actions ipp-form-actions">
              <button type="button" className="toolbtn primary" disabled={!identityOk || !amountOk || !tipOk || busy} onClick={submit}>{busy ? (viaProvider ? tr('ipp.lopen.asking') : tr('ipp.lopen.storing')) : (viaProvider ? tr('ipp.lopen.withProvider') : tr('ipp.lopen.store'))}</button>
              <button type="button" className="toolbtn" onClick={onClose}>{tr('common.cancel')}</button>
            </div>
          </div>
        ) : (
          <div className="ipp-form">
            <div className="summary-list" role="status">
              <div className="summary-row"><span className="k">{tr('ipp.lopen.scheme')}</span><span className="v">{ippFlowLabel(opened.provider_schemes)}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.lopen.escrow')}</span><span className="v mono ipp-break">{opened.id}</span></div>
              {opened.provider_slot_id != null && (
                <div className="summary-row"><span className="k">{tr('ipp.samSlot')}</span><span className="v mono">{opened.provider_slot_id}</span></div>
              )}
              {opened.endpoint_source && (
                <div className="summary-row"><span className="k">{tr('ipp.endpoint')}</span>
                  <span className="v">{ippEndpointSourceLabel(opened.endpoint_source)}
                    {opened.provider_url ? <> · <span className="mono ipp-break">{opened.provider_url}</span></> : null}
                  </span>
                </div>
              )}
              {opened.terms_hash_hex && (
                <div className="summary-row"><span className="k">{tr('ipp.termsHash')}</span><span className="v mono">{shortHash(opened.terms_hash_hex, 8, 6)}</span></div>
              )}
              {opened.meta_hash_hex && (
                <div className="summary-row"><span className="k">{tr('ipp.metaHash')}</span><span className="v mono">{shortHash(opened.meta_hash_hex, 8, 6)}</span></div>
              )}
              <div className="summary-row"><span className="k">{tr('ipp.unlock')}</span><span className="v">#{fmtHeight(opened.unlock_height)}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.lopen.fund')}</span><span className="v mono ipp-break">{opened.policy_hash_hex}</span></div>
            </div>
            <ol className="ipp-steps ipp-steps-v" aria-label={tr('ipp.lopen.next')}>
              <li><span className="ipp-step-dot" aria-hidden="true" /><span>{tr('ipp.lopen.next1')}</span></li>
              <li><span className="ipp-step-dot" aria-hidden="true" /><span>{tr('ipp.lopen.next2')}</span></li>
              <li><span className="ipp-step-dot" aria-hidden="true" /><span>{tr('ipp.lopen.next3')}</span></li>
            </ol>
            <div className="cnt-form-actions ipp-form-actions">
              <button type="button" ref={firstRef} className="toolbtn primary" onClick={async () => { if (await ippBackupPolicies(toast)) onOpened(); }}>{tr('ipp.card.backup')}</button>
              <button type="button" className="toolbtn" onClick={onClose}>{tr('ipp.done')}</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Add a funding output to a live balance (positional: height + output index) ─

function IppFundingForm({ bal, onAdded, toast }) {
  const [height, setHeight] = React.useState('');
  const [idx, setIdx] = React.useState('0');
  const [amount, setAmount] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const id = React.useId();
  const valid = /^\d+$/.test(height) && /^\d+$/.test(idx) && Number(idx) < 65536 && Number(amount) > 0;
  const add = async () => {
    setBusy(true);
    const r = await window.filamentEscrow.addOutpoint(bal.id, {
      height: Number(height), output_idx: Number(idx), value_atoms: Math.round(Number(amount) * IPP_ATOMS),
    });
    setBusy(false);
    if (!r.ok) { toast(tr('ipp.fund.failed', { error: trServer(r.error) }), 'err'); return; }
    toast(tr('ipp.fund.added', { output: `${height}:${idx}` }), 'ok');
    setHeight(''); setAmount('');
    onAdded();
  };
  return (
    <div className="ipp-fund-form ipp-live-funding" role="group" aria-label={tr('ipp.fund.label', { name: bal.providerName })}>
      <div className="field"><label htmlFor={`${id}-h`}>{tr('ipp.fund.height')}</label>
        <input id={`${id}-h`} inputMode="numeric" value={height} onChange={e => setHeight(e.target.value.trim())} /></div>
      <div className="field"><label htmlFor={`${id}-i`}>{tr('ipp.fund.index')}</label>
        <input id={`${id}-i`} inputMode="numeric" value={idx} onChange={e => setIdx(e.target.value.trim())} /></div>
      <div className="field"><label htmlFor={`${id}-a`}>{tr('ipp.amountIn', { unit: ippUnit(bal.isBeacon) })}</label>
        <input id={`${id}-a`} type="number" min={0} step="any" value={amount} onChange={e => setAmount(e.target.value)} /></div>
      <button type="button" className="toolbtn primary" disabled={!valid || busy} onClick={add}>{busy ? tr('ipp.fund.adding') : tr('ipp.fund.add')}</button>
    </div>
  );
}

// ── Provider actions on a live balance opened through an endpoint (IPP-MSG-1) ─

function IppProviderPanel({ bal, onDone, toast }) {
  const [txid, setTxid] = React.useState('');
  const [to, setTo] = React.useState('');
  const [amount, setAmount] = React.useState('');
  const [fee, setFee] = React.useState('');
  const [reqId, setReqId] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [commitment, setCommitment] = React.useState(null);
  const id = React.useId();
  const hex64 = v => /^[0-9a-fA-F]{64}$/.test(v.trim());
  const canPay = hex64(to) && Number(amount) > 0 && Number(fee) >= 0 && fee !== '' && reqId.trim() !== '' && bal.slots.length > 0;

  const notify = async () => {
    setBusy(true);
    const r = await window.filamentIpp.funding(bal.id, { funding_txid_hex: txid.trim() });
    setBusy(false);
    if (!r.ok) { toast(tr('ipp.panel.tellFailed', { error: trServer(r.error) }), 'err'); return; }
    toast(tr('ipp.panel.told', { n: r.data.outpoints_reported }), 'ok');
  };
  const pay = async () => {
    setBusy(true); setCommitment(null);
    const r = await window.filamentIpp.pay(bal.id, {
      to_hex: to.trim(), amount_atoms: Math.round(Number(amount) * IPP_ATOMS), fee_atoms: Math.round(Number(fee) * IPP_ATOMS),
      payment_request_id: reqId.trim(),
    });
    setBusy(false);
    if (!r.ok) { toast(tr('offer.failed', { error: trServer(r.error) }), 'err'); onDone?.(); return; }
    setCommitment(r.data);
    toast(tr('ipp.panel.committed'), 'ok');
    onDone?.();
  };

  return (
    <details className="ipp-provider-panel ipp-live-surface">
      <summary>{tr('ipp.panel.title')} · <span className="mono ipp-break">{bal.providerUrl}</span></summary>
      <div className="ipp-live-section">
        <section className="ipp-live-step" aria-labelledby={`${id}-fund-heading`}>
          <h4 id={`${id}-fund-heading`} className="ipp-live-heading">{tr('ipp.panel.step1')}</h4>
          <div className="ipp-fund-form ipp-live-notify" role="group" aria-label={tr('ipp.panel.tellLabel', { name: bal.providerName })}>
            <div className="field"><label htmlFor={`${id}-t`}>{tr('ipp.panel.txid')}</label>
              <input id={`${id}-t`} className="mono" value={txid} onChange={e => setTxid(e.target.value)} placeholder={tr('ipp.lopen.keyHint')} /></div>
            <button type="button" className="toolbtn" disabled={busy || !hex64(txid) || bal.slots.length === 0} onClick={notify}>{tr('ipp.panel.tell')}</button>
          </div>
          <div className="hint">{tr('ipp.panel.tellHint')}</div>
        </section>
        <section className="ipp-live-step" aria-labelledby={`${id}-pay-heading`}>
          <h4 id={`${id}-pay-heading`} className="ipp-live-heading">{tr('ipp.panel.step2')}</h4>
          <div className="ipp-fund-form ipp-live-payment" role="group" aria-label={tr('ipp.panel.payLabel', { name: bal.providerName })}>
            <div className="field ipp-live-wide"><label htmlFor={`${id}-to`}>{tr('ipp.panel.merchant')}</label>
              <input id={`${id}-to`} className="mono" value={to} onChange={e => setTo(e.target.value)} placeholder={tr('ipp.lopen.keyHint')} /></div>
            <div className="field"><label htmlFor={`${id}-am`}>{tr('ipp.amountIn', { unit: ippUnit(bal.isBeacon) })}</label>
              <input id={`${id}-am`} type="number" min={0} step="any" value={amount} onChange={e => setAmount(e.target.value)} /></div>
            <div className="field"><label htmlFor={`${id}-fe`}>{tr('send.fee', { unit: ippUnit(bal.isBeacon) })}</label>
              <input id={`${id}-fe`} type="number" min={0} step="any" value={fee} onChange={e => setFee(e.target.value)} /></div>
            <div className="field ipp-live-wide"><label htmlFor={`${id}-rq`}>{tr('ipp.panel.request')}</label>
              <input id={`${id}-rq`} value={reqId} onChange={e => setReqId(e.target.value)} placeholder={tr('ipp.panel.requestHint')} /></div>
            <div className="ipp-live-actions ipp-live-wide">
              <button type="button" className="toolbtn primary" disabled={busy || !canPay} onClick={pay}>{busy ? tr('common.working') : tr('ipp.panel.pay')}</button>
            </div>
          </div>
          {commitment && (
            <div className="ipp-live-result">
              <div className="summary-list" role="status">
                <div className="summary-row"><span className="k">{tr('ipp.panel.committedRow')}</span><span className="v">{tr('ipp.panel.amountFee', { amount: `${commitment.commitment.amount_atoms / IPP_ATOMS} ${ippUnit(bal.isBeacon)}`, fee: commitment.commitment.fee_atoms / IPP_ATOMS })}</span></div>
                <div className="summary-row"><span className="k">{tr('ipp.panel.settles')}</span><span className="v">#{fmtHeight(commitment.commitment.settle_by_height)}</span></div>
                <div className="summary-row"><span className="k">{tr('ipp.panel.payTxid')}</span><span className="v mono ipp-break">{commitment.txid}</span></div>
              </div>
              <div className="ipp-live-actions">
                <button type="button" className="toolbtn" onClick={() => ippCopyOffer(commitment.offer, toast)}>{tr('offer.copy')}</button>
              </div>
              <div className="hint">{tr('ipp.panel.checks')}</div>
              <div className="alert-banner warn">
                <span aria-hidden="true"><Icon name="alert" size={14} /></span>
                <div className="body">{tr('ipp.panel.confirmSelf')}</div>
              </div>
            </div>
          )}
        </section>
      </div>
    </details>
  );
}

// ── Held payments on a live balance (NH-D) ────────────────────────────────────
// States come from the backend (escrow_api::held_state); heights are the escrow chain's.

const IPP_HELD_KIND = {
  unanswered: 'warn', held: 'acc', releasing: 'acc', late: 'warn', at_risk: 'bad', recoverable: 'bad', spent: 'ok', unknown: 'warn',
};

function IppHeldPayments({ bal, toast, onRefresh }) {
  const [busy, setBusy] = React.useState('');
  if (!bal.payments?.length) return null;
  const tip = bal.tipHeight;
  const copy = async (p) => {
    const r = await window.filamentIpp.offer(bal.id, p.id);
    if (!r.ok) { toast(tr('ipp.held.noOffer', { error: trServer(r.error) }), 'err'); return; }
    ippCopyOffer(r.data, toast);
  };
  const dispute = async (p) => {
    const reason = window.prompt(tr('ipp.report.askHeld', { id: p.id }), '');
    if (reason === null) return;
    setBusy(p.id);
    const r = await window.filamentIpp.dispute(bal.id, { payment_request_id: p.id, reason });
    setBusy('');
    if (!r.ok) { toast(tr('ipp.report.failed', { error: trServer(r.error) }), 'err'); return; }
    toast(tr('ipp.report.done', { ref: r.data.case_ref }), 'ok');
    onRefresh?.();
  };
  // The provider did not answer: the same request again gets its commitment, and never a second payment.
  const again = async (p) => {
    setBusy(p.id);
    const r = await window.filamentIpp.pay(bal.id, {
      to_hex: p.merchant, amount_atoms: p.amountAtoms, fee_atoms: p.feeAtoms, payment_request_id: p.id,
    });
    setBusy('');
    if (!r.ok) { toast(tr('offer.failed', { error: trServer(r.error) }), 'err'); return; }
    toast(tr('ipp.panel.committed'), 'ok');
    onRefresh?.();
  };
  const alerts = bal.payments.filter(p => IPP_HELD_ALERT[p.state]);
  return (
    <section className="ipp-held" aria-label={tr('ipp.held.listLabel', { name: bal.providerName })}>
      {alerts.map(p => (
        <div key={`a-${p.id}`} className={`alert-banner ${IPP_HELD_ALERT[p.state] === 'bad' ? 'bad' : 'warn'}`} role="alert">
          <span aria-hidden="true"><Icon name="alert" size={14} /></span>
          <div className="body">
            {p.state === 'recoverable'
              ? trRich('ipp.held.alertRecover', { id: p.id, height: `#${fmtHeight(bal.unlockH)}` })
              : <>{trRich('ipp.held.alertLate', { id: p.id, height: `#${fmtHeight(p.settleBy)}` })}
                {p.state === 'at_risk' && ` ${tr('ipp.held.alertContact', { name: bal.providerName, height: `#${fmtHeight(bal.unlockH)}` })}`}</>}
          </div>
        </div>
      ))}
      <div className="k-label">{tr('ipp.held.title')}</div>
      <ul className="ipp-held-list">
        {bal.payments.map(p => {
          const kind = IPP_HELD_KIND[p.state];
          const inWindow = tip != null && tip < p.windowEnd;
          return (
            <li key={p.id} className={`ipp-held-row ${p.state}`}>
              <div className="ipp-held-main">
                <span className="mono">{p.id}</span>
                <span className="mono">{ippAmt(p.amount, bal.isBeacon)}</span>
                <Pill kind={kind || 'acc'}>{kind ? tr(`ipp.held.state.${p.state}`) : p.state}</Pill>
                {p.caseRef && <Pill kind="warn">{tr('ipp.held.dispute', { ref: p.caseRef })}</Pill>}
              </div>
              {p.state === 'unanswered' && <div className="hint">{tr('ipp.held.unansweredHint')}</div>}
              {p.state !== 'unanswered' && <div className="hint">
                {tr('ipp.pay.windowEnds', { height: `#${fmtHeight(p.windowEnd)}` })}{tip != null && inWindow ? ` (${tr('ipp.left', { time: ippBlocksToText(p.windowEnd - tip, bal.isBeacon) })})` : ''}
                {' · '}{tr('ipp.pay.settleBy', { height: `#${fmtHeight(p.settleBy)}` })} · {trRich('ipp.pay.tx', { txid: shortHash(p.txid) })}
              </div>}
              <div className="ipp-held-actions">
                {p.state === 'unanswered'
                  ? <button type="button" className="toolbtn" disabled={busy === p.id} onClick={() => again(p)}>{tr('ipp.held.again')}</button>
                  : <button type="button" className="toolbtn ghost" onClick={() => copy(p)}>{tr('offer.copy')}</button>}
                {!p.caseRef && (p.state === 'unanswered' || (p.state === 'held' && inWindow)) && (
                  <button type="button" className="toolbtn" disabled={busy === p.id} onClick={() => dispute(p)}>{tr('ipp.pay.report')}</button>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

// ── Merchant side (NH-G9) ─────────────────────────────────────────────────────
// 1 check the payer's offer through this wallet's own nodes; 2 confirm delivery.

const IPP_CHECKS = ['signature', 'merchant', 'chain', 'policy', 'timing', 'tip', 'outputs', 'endpoint'];

function IppMerchantCheck({ result }) {
  const c = result.commitment;
  const seen = result.seen_before;
  const at = (unix) => new Date(unix * 1000).toLocaleString();
  const kind = !result.ok ? 'bad' : seen ? 'warn' : 'ok';
  return (
    <div className="ipp-live-result" role="status">
      <div className={`alert-banner ${kind}`}>
        <span aria-hidden="true"><Icon name={kind === 'ok' ? 'check' : 'alert'} size={14} /></span>
        <div className="body">
          {!result.ok ? tr('ipp.check.notPaid') : !seen ? tr('ipp.check.passed') : null}
          {seen && <div>{seen.delivered_at_unix != null
            ? tr('ipp.check.seenDelivered', { time: at(seen.delivered_at_unix) })
            : tr('ipp.check.seenBefore', { time: at(seen.checked_at_unix) })}</div>}
        </div>
      </div>
      <ul className="ipp-check-list">
        {result.lines.map(l => (
          <li key={l.name} className={`ipp-check ${l.ok ? 'ok' : 'bad'}`}>
            <Pill kind={l.ok ? 'ok' : 'bad'}>{l.ok ? tr('ipp.check.ok') : tr('ipp.check.fail')}</Pill>
            <span className="ipp-check-name">{IPP_CHECKS.includes(l.name) ? tr(`ipp.check.${l.name}`) : l.name}</span>
            <span className="hint" dir="auto">{trServer(l.detail)}</span>
          </li>
        ))}
      </ul>
      {c && (
        <div className="summary-list">
          <div className="summary-row"><span className="k">{tr('ipp.check.request')}</span><span className="v mono">{c.payment_request_id}</span></div>
          <div className="summary-row"><span className="k">{tr('ipp.amount')}</span><span className="v">{c.amount_atoms / IPP_ATOMS} {ippUnit(c.chain_id === 0)}</span></div>
          <div className="summary-row"><span className="k">{tr('ipp.check.windowEnds')}</span><span className="v">#{fmtHeight(c.window_end_height)}</span></div>
          <div className="summary-row"><span className="k">{tr('ipp.check.settles')}</span><span className="v">#{fmtHeight(c.settle_by_height)}</span></div>
          <div className="summary-row"><span className="k">{tr('ipp.check.yourTip')}</span><span className="v">{result.tip_height != null ? `#${fmtHeight(result.tip_height)}` : tr('common.notAvailable')}</span></div>
        </div>
      )}
    </div>
  );
}

function IppMerchantDelivery({ toast }) {
  const [offerText, setOfferText] = React.useState('');
  const [check, setCheck] = React.useState(null);
  const [url, setUrl] = React.useState('');
  const [key, setKey] = React.useState('');
  const [reqId, setReqId] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [txid, setTxid] = React.useState('');
  const [unlisted, setUnlisted] = React.useState(false);
  const id = React.useId();
  const keyOk = /^(0x)?[0-9a-fA-F]{64}$/.test(key.trim());
  const ok = url.trim() !== '' && keyOk && reqId.trim() !== '' && !!check?.ok;
  const parsed = React.useMemo(() => { try { return JSON.parse(offerText); } catch { return null; } }, [offerText]);
  const runCheck = async () => {
    setBusy(true); setCheck(null);
    const r = await window.filamentIpp.merchantCheck({
      offer: parsed, provider_pk_hex: key.trim().replace(/^0x/, ''), allow_unlisted_provider: unlisted,
    });
    setBusy(false);
    if (!r.ok) { toast(tr('ipp.check.failed', { error: trServer(r.error) }), 'err'); return; }
    setCheck(r.data);
    if (r.data.commitment) { setReqId(r.data.commitment.payment_request_id); }
    // The address the check settled on (the agreement's when it has one), not one left from an earlier offer.
    if (r.data.ok) setUrl(r.data.provider_url);
  };
  const confirm = async () => {
    setBusy(true); setTxid('');
    const r = await window.filamentIpp.deliveryConfirm({
      provider_url: url.trim(), provider_pk_hex: key.trim().replace(/^0x/, ''), payment_request_id: reqId.trim(),
    });
    setBusy(false);
    if (!r.ok) { toast(tr('ipp.deliver.failed', { error: trServer(r.error) }), 'err'); return; }
    setTxid(r.data.txid_hex);
    toast(tr('ipp.deliver.done'), 'ok');
  };
  return (
    <details className="ipp-provider-panel ipp-live-surface">
      <summary>{tr('ipp.mc.title')}</summary>
      <section className="ipp-live-section ipp-live-step" aria-labelledby={`${id}-check-heading`}>
        <h4 id={`${id}-check-heading`} className="ipp-live-heading">{tr('ipp.mc.step1')}</h4>
        <div className="ipp-fund-form ipp-live-delivery" role="group" aria-label={tr('ipp.mc.form1')}>
          <div className="field ipp-live-wide"><label htmlFor={`${id}-k`}>{tr('ipp.mc.key')}</label>
            <input id={`${id}-k`} className="mono" value={key} onChange={e => { setKey(e.target.value); setCheck(null); }} placeholder={tr('ipp.mc.keyHint')} /></div>
          <div className="field ipp-live-wide">
            <label className="ipp-check" htmlFor={`${id}-unl`}>
              <input id={`${id}-unl`} type="checkbox" checked={unlisted} onChange={e => { setUnlisted(e.target.checked); setCheck(null); }} />
              {' '}{tr('ipp.mc.unlisted')}
            </label>
          </div>
          <div className="field ipp-live-wide"><label htmlFor={`${id}-o`}>{tr('ipp.mc.offer')}</label>
            <textarea id={`${id}-o`} className="mono" rows={4} value={offerText} onChange={e => { setOfferText(e.target.value); setCheck(null); }}
                      placeholder={tr('ipp.mc.offerHint')} /></div>
          <div className="ipp-live-actions ipp-live-wide">
            <button type="button" className="toolbtn primary" disabled={busy || !parsed || !keyOk} onClick={runCheck}>{busy ? tr('ipp.mc.checking') : tr('ipp.mc.check')}</button>
          </div>
        </div>
        <div className="hint">{tr('ipp.mc.hint')}</div>
        {offerText.trim() !== '' && !parsed && <div className="hint">{tr('ipp.mc.badJson')}</div>}
        {check && <IppMerchantCheck result={check} />}
      </section>
      <section className="ipp-live-section ipp-live-step" aria-labelledby={`${id}-delivery-heading`}>
        <h4 id={`${id}-delivery-heading`} className="ipp-live-heading">{tr('ipp.mc.step2')}</h4>
        <div className="ipp-fund-form ipp-live-delivery" role="group" aria-label={tr('ipp.mc.form2')}>
          <div className="field ipp-live-wide"><label htmlFor={`${id}-u`}>{tr('ipp.mc.endpoint')}</label>
            <input id={`${id}-u`} className="mono" value={url} onChange={e => setUrl(e.target.value)} placeholder="https://provider.example" /></div>
          <div className="field ipp-live-wide"><label htmlFor={`${id}-r`}>{tr('ipp.panel.request')}</label>
            <input id={`${id}-r`} value={reqId} onChange={e => setReqId(e.target.value)} /></div>
          <div className="ipp-live-actions ipp-live-wide">
            <button type="button" className="toolbtn primary" disabled={busy || !ok} onClick={confirm}>{busy ? tr('ipp.mc.confirming') : tr('ipp.mc.confirm')}</button>
          </div>
        </div>
        {!check?.ok && <div className="hint">{tr('ipp.mc.confirmHint')}</div>}
        <div className="hint">{tr('ipp.mc.signedHint')}</div>
        {txid && <div className="summary-list" role="status"><div className="summary-row"><span className="k">{tr('ipp.panel.payTxid')}</span><span className="v mono ipp-break">{txid}</span></div></div>}
      </section>
    </details>
  );
}

// ── Live actions used by IppBalancesTab ───────────────────────────────────────

async function ippLiveRecover(bal, toast) {
  const slots = bal.slots.filter(s => s.state !== 'paid');
  const total = slots.reduce((a, s) => a + s.amount, 0);
  if (!window.confirm(tr('ipp.recover.ask', { amount: ippAmt(total, bal.isBeacon), name: bal.providerName,
    fee: `${IPP_RECOVERY_FEE_ATOMS / IPP_ATOMS} ${ippUnit(bal.isBeacon)}` }))) return false;
  const outpoints = slots.map(s => ({ height: s.outpoint.height, output_idx: s.outpoint.output_idx }));
  const r = await window.filamentEscrow.recover(bal.id, { fee_atoms: IPP_RECOVERY_FEE_ATOMS, broadcast: true, outpoints });
  if (!r.ok) { toast(tr('ipp.recover.failed', { error: trServer(r.error) }), 'err'); return false; }
  toast(tr('ipp.recover.done', { txid: `${r.data.txid.slice(0, 12)}…` }), 'ok');
  return true;
}

Object.assign(window, {
  ippLiveBalance, ippBackupPolicies, ippLiveRecover, IppLiveBanner, IppLiveOpenDialog, IppFundingForm, IppHotKeyBar,
  IppProviderPanel, IppMerchantDelivery, IppHeldPayments, IppMerchantCheck,
});
