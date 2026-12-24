// src/view-settings.jsx — node endpoint, network, storage, display preferences

// FIL-TAURI-CFG-1: indexer endpoints, persisted with the rest of the node config
// (Tauri: <app_data_dir>/config.toml via post_config; HTTP: POST /config).
const DEFAULT_PORTAL_URL = 'https://portal-api.hcrn.net';
function SettingsDataSources({ toast }) {
  const [cfg, setCfg]   = React.useState(null);
  const [text, setText] = React.useState('');
  const [portal, setPortal] = React.useState('');
  const [portalOff, setPortalOff] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const isTauri = typeof window !== 'undefined' && !!window.__TAURI__;

  React.useEffect(() => {
    let live = true;
    fetchConfig().then(c => {
      if (!live || !c) return;
      setCfg(c);
      setText((c.indexer_endpoints || []).join('\n'));
      setPortal(c.portal_url || '');
      setPortalOff(c.portal_url === '');
    });
    return () => { live = false; };
  }, []);

  const save = async () => {
    if (!cfg) return;
    const indexer_endpoints = [...new Set(text.split(/[\s,]+/).map(x => x.trim().replace(/\/+$/, '')).filter(Boolean))];
    const next = { ...cfg, indexer_endpoints };
    // null: the node's default portal; '': no portal at all.
    if (!isTauri) next.portal_url = portalOff ? '' : (portal.trim().replace(/\/+$/, '') || null);
    setBusy(true);
    try {
      if (isTauri) {
        await window.__TAURI__.core.invoke('post_config', { cfg: next });
      } else if (!(await postConfig(next))) {
        throw new Error(tr('set.nodeRefused'));
      }
      setCfg(next);
      toast(tr('set.src.saved'), 'ok');
    } catch (e) {
      toast(String(e), 'err');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title={tr('set.src.title')}>
      <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
        <div className="field">
          <label htmlFor="set-indexers">{tr('set.src.indexers')}</label>
          <textarea id="set-indexers" rows={3} value={text} disabled={!cfg || busy}
                    onChange={e => setText(e.target.value)}
                    placeholder="http://127.0.0.1:8380"
                    className="mono" style={{ fontSize:12, resize:'vertical' }} />
          <div className="hint">
            {tr('set.src.indexersHint')}{!cfg && ` ${tr('set.noNode')}`}
          </div>
        </div>
        {!isTauri && (
          <div className="field">
            <label htmlFor="set-portal">{tr('set.src.portal')}</label>
            <input id="set-portal" type="text" value={portal} disabled={!cfg || busy || portalOff}
                   onChange={e => setPortal(e.target.value)}
                   placeholder={tr('set.src.portalDefault', { url: DEFAULT_PORTAL_URL })}
                   className="mono" style={{ fontSize:12 }} />
            <label style={{ display:'flex', gap:6, alignItems:'center', marginTop:6, fontSize:12 }}>
              <input type="checkbox" checked={portalOff} disabled={!cfg || busy}
                     onChange={e => setPortalOff(e.target.checked)} />{tr('set.src.portalOff')}</label>
            <div className="hint">
              {trRich('set.src.portalHint', { url: DEFAULT_PORTAL_URL })}
            </div>
          </div>
        )}
        <div>
          <button type="button" className="toolbtn primary" onClick={save} disabled={!cfg || busy}>
            <Icon name="check" size={12}/> {tr('ipp.save')}</button>
        </div>
      </div>
    </Card>
  );
}

// Take a free assignable SAM slot (SamOp::Rent). Deposit leaves the tx until Release.
function SettingsSamRent({ toast }) {
  const [slotId, setSlotId] = React.useState('');
  const [deposit, setDeposit] = React.useState('');
  const [assessed, setAssessed] = React.useState('');
  const [addressHex, setAddressHex] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [last, setLast] = React.useState(null);

  const slotOk = /^\d+$/.test(slotId.trim()) && Number(slotId) >= 2 && Number(slotId) <= 32767;
  const depositAtoms = Number(deposit.trim());
  const assessedAtoms = Number(assessed.trim());
  const amountsOk = Number.isInteger(depositAtoms) && depositAtoms > 0
    && Number.isInteger(assessedAtoms) && assessedAtoms > 0;
  const addrOk = !addressHex.trim() || /^[0-9a-fA-F]{64}$/.test(addressHex.trim());

  const submit = async (dryRun) => {
    if (!window.filamentSam?.rent) {
      toast(tr('sam.rent.unavailable'), 'err');
      return;
    }
    if (!amountsOk) {
      toast(tr('sam.rent.amountsBad'), 'err');
      return;
    }
    if (!addrOk) {
      toast(tr('sam.rent.addressBad'), 'err');
      return;
    }
    setBusy(true);
    const req = {
      slot_id: Number(slotId.trim()),
      deposit_atoms: depositAtoms,
      self_assessed_value_atoms: assessedAtoms,
      address_hex: addressHex.trim(),
    };
    const r = await window.filamentSam.rent(req, { dry_run: !!dryRun });
    setBusy(false);
    if (!r.ok) {
      toast(trServer(r.error) || tr('sam.rent.failed'), 'err');
      return;
    }
    setLast(r.data);
    if (!dryRun && r.data?.slot_id != null) samRememberDeposit(r.data.slot_id, r.data.deposit_atoms);
    toast(dryRun
      ? tr('sam.rent.signed', { slot: r.data?.slot_id })
      : tr('sam.rent.submitted', { txid: shortHash(r.data?.txid, 8, 6) }), 'ok');
  };

  return (
    <Card title={tr('sam.rent.title')}>
      <div className="sam-stack">
        <div className="hint">
          {tr('sam.rent.hint')}
        </div>
        <div className="field">
          <label htmlFor="rent-sam-slot">{tr('sam.slotId')}</label>
          <input id="rent-sam-slot" className="mono" value={slotId} disabled={busy}
                 onChange={e => setSlotId(e.target.value)} placeholder="4" />
        </div>
        <div className="field">
          <label htmlFor="rent-sam-deposit">{tr('sam.rent.deposit')}</label>
          <input id="rent-sam-deposit" className="mono" value={deposit} disabled={busy}
                 onChange={e => setDeposit(e.target.value)} placeholder="50000000" />
        </div>
        <div className="field">
          <label htmlFor="rent-sam-assessed">{tr('sam.rent.assessed')}</label>
          <input id="rent-sam-assessed" className="mono" value={assessed} disabled={busy}
                 onChange={e => setAssessed(e.target.value)} placeholder="1000000000" />
        </div>
        <div className="field">
          <label htmlFor="rent-sam-addr">{tr('sam.rent.address')}</label>
          <input id="rent-sam-addr" className="mono" value={addressHex} disabled={busy}
                 onChange={e => setAddressHex(e.target.value)}
                 placeholder={tr('sam.rent.addressHolder')} />
        </div>
        <div className="sam-actions">
          <button type="button" className="toolbtn" disabled={!slotOk || !amountsOk || !addrOk || busy}
                  onClick={() => submit(true)}>{tr('sam.dryRun')}</button>
          <button type="button" className="toolbtn primary" disabled={!slotOk || !amountsOk || !addrOk || busy}
                  onClick={() => submit(false)}>{tr('sam.submit')}</button>
        </div>
        {last && (
          <dl className="ipp-terms sam-results">
            <dt>{tr('dash.status')}</dt><dd className="mono">{last.status || tr('common.notAvailable')}</dd>
            <dt>{tr('sam.res.slot')}</dt><dd className="mono">{last.slot_id ?? tr('common.notAvailable')}</dd>
            <dt>{tr('sam.res.deposit')}</dt><dd className="mono">{last.deposit_atoms != null ? String(last.deposit_atoms) : tr('common.notAvailable')}</dd>
            <dt>{tr('sam.res.tx')}</dt><dd className="mono">{last.txid ? shortHash(last.txid, 8, 6) : tr('common.notAvailable')}</dd>
          </dl>
        )}
      </div>
    </Card>
  );
}

// Deposits this wallet locked with Rent, by slot id, so Release can offer the exact refund (SAR-10).
const SAM_DEPOSITS_KEY = 'filament.sam.rentDeposits';
function samRememberedDeposits() {
  try { return JSON.parse(localStorage.getItem(SAM_DEPOSITS_KEY) || '{}') || {}; } catch (_) { return {}; }
}
function samRememberDeposit(slotId, atoms) {
  if (!Number.isInteger(atoms) || atoms <= 0) return;
  try {
    const all = samRememberedDeposits();
    all[String(slotId)] = atoms;
    localStorage.setItem(SAM_DEPOSITS_KEY, JSON.stringify(all));
  } catch (_) { /* storage unavailable: the refund is typed by hand */ }
}

// Owner-only slot changes: Reassess (value / address) and Release (free the slot, refund the deposit).
function SettingsSamOwnerOps({ toast }) {
  const [slotId, setSlotId] = React.useState('');
  const [assessed, setAssessed] = React.useState('');
  const [addressHex, setAddressHex] = React.useState('');
  const [refund, setRefund] = React.useState('');
  const [liveDeposit, setLiveDeposit] = React.useState(null); // number | null | 'err'
  const [confirmRelease, setConfirmRelease] = React.useState(false);
  const keepReleaseRef = React.useRef(null);
  const [busy, setBusy] = React.useState(false);
  const [last, setLast] = React.useState(null);

  const slotOk = /^\d+$/.test(slotId.trim()) && Number(slotId) >= 2 && Number(slotId) <= 32767;
  const assessedAtoms = Number(assessed.trim());
  const assessedOk = assessed.trim() !== '' && Number.isInteger(assessedAtoms) && assessedAtoms > 0;
  const addrOk = !addressHex.trim() || /^[0-9a-fA-F]{64}$/.test(addressHex.trim());
  const refundAtoms = Number(refund.trim());
  const refundOk = refund.trim() !== '' && Number.isInteger(refundAtoms) && refundAtoms > 0;
  const remembered = slotOk ? samRememberedDeposits()[String(Number(slotId))] : undefined;
  const liveOk = typeof liveDeposit === 'number' && liveDeposit > 0;

  React.useEffect(() => { setConfirmRelease(false); }, [slotId, refund]);
  React.useEffect(() => {
    if (confirmRelease) keepReleaseRef.current?.focus();
  }, [confirmRelease]);
  React.useEffect(() => {
    if (!slotOk || !window.filamentSam?.workingSlot) {
      setLiveDeposit(null);
      return;
    }
    let cancelled = false;
    setLiveDeposit(null);
    window.filamentSam.workingSlot(Number(slotId.trim())).then((r) => {
      if (cancelled) return;
      if (!r.ok || r.data?.deposit_atoms == null) {
        setLiveDeposit('err');
        return;
      }
      const atoms = Number(r.data.deposit_atoms);
      if (!Number.isInteger(atoms) || atoms <= 0) {
        setLiveDeposit('err');
        return;
      }
      setLiveDeposit(atoms);
      setRefund(String(atoms));
    });
    return () => { cancelled = true; };
  }, [slotId, slotOk]);

  const run = async (kind, dryRun) => {
    const fn = kind === 'release' ? window.filamentSam?.release : window.filamentSam?.reassess;
    if (!fn) {
      toast(tr(`sam.${kind}.unavailable`), 'err');
      return;
    }
    const req = kind === 'release'
      ? buildSamReleaseRequest(slotId.trim(), refundAtoms, liveOk ? liveDeposit : null)
      : { slot_id: Number(slotId.trim()), self_assessed_value_atoms: assessedAtoms, address_hex: addressHex.trim() };
    setBusy(true);
    const r = await fn(req, { dry_run: !!dryRun });
    setBusy(false);
    setConfirmRelease(false);
    if (!r.ok) {
      toast(trServer(r.error) || tr(`sam.${kind}.failed`), 'err');
      return;
    }
    setLast(r.data);
    toast(dryRun
      ? tr(`sam.${kind}.signed`, { slot: r.data?.slot_id })
      : tr(`sam.${kind}.submitted`, { txid: shortHash(r.data?.txid, 8, 6) }), 'ok');
  };

  return (
    <Card title={tr('sam.own.title')}>
      <div className="sam-stack">
        <div className="hint">{tr('sam.own.hint')}</div>
        <div className="field">
          <label htmlFor="own-sam-slot">{tr('sam.slotId')}</label>
          <input id="own-sam-slot" className="mono" value={slotId} disabled={busy}
                 aria-invalid={slotId.trim() !== '' && !slotOk}
                 onChange={e => setSlotId(e.target.value)} placeholder="4" />
        </div>
        <fieldset className="field sam-section">
          <legend>{tr('sam.own.reassess')}</legend>
          <label htmlFor="own-sam-assessed">{tr('sam.own.assessed')}</label>
          <input id="own-sam-assessed" className="mono" value={assessed} disabled={busy}
                 aria-invalid={assessed.trim() !== '' && !assessedOk}
                 onChange={e => setAssessed(e.target.value)} />
          <div className="hint">{tr('sam.own.addressDelay')}</div>
          <label htmlFor="own-sam-addr">{tr('sam.own.address')}</label>
          <input id="own-sam-addr" className="mono" value={addressHex} disabled={busy}
                 aria-invalid={!addrOk}
                 onChange={e => setAddressHex(e.target.value)} placeholder={tr('sam.own.addressHolder')} />
          <div className="sam-actions sam-actions-spaced">
            <button type="button" className="toolbtn" disabled={!slotOk || !assessedOk || !addrOk || busy}
                    onClick={() => run('reassess', true)}>{tr('sam.dryRun')}</button>
            <button type="button" className="toolbtn primary" disabled={!slotOk || !assessedOk || !addrOk || busy}
                    onClick={() => run('reassess', false)}>{tr('sam.submit')}</button>
          </div>
        </fieldset>
        <fieldset className="field sam-section">
          <legend>{tr('sam.own.release')}</legend>
          <label htmlFor="own-sam-refund">{tr('sam.own.refund')}</label>
          <input id="own-sam-refund" className="mono" value={refund} disabled={busy}
                 aria-invalid={refund.trim() !== '' && !refundOk}
                 onChange={e => setRefund(e.target.value)} />
          <div className="hint">{tr('sam.own.reloadHint')}</div>
          {liveOk && (
            <div className="hint">{tr('sam.own.live', { atoms: liveDeposit })}</div>
          )}
          {liveDeposit === 'err' && (
            <div className="hint">{tr('sam.own.liveFailed')}</div>
          )}
          {liveOk && String(liveDeposit) !== refund.trim() && (
            <button type="button" className="toolbtn" disabled={busy}
                    onClick={() => setRefund(String(liveDeposit))}>
              {tr('sam.own.useLive', { slot: Number(slotId), atoms: liveDeposit })}
            </button>
          )}
          {!liveOk && remembered != null && String(remembered) !== refund.trim() && (
            <button type="button" className="toolbtn" disabled={busy}
                    onClick={() => setRefund(String(remembered))}>
              {tr('sam.own.useRemembered', { slot: Number(slotId), atoms: remembered })}
            </button>
          )}
          <div className="sam-actions sam-actions-spaced">
            <button type="button" className="toolbtn" disabled={!slotOk || !refundOk || busy}
                    onClick={() => run('release', true)}>{tr('sam.dryRun')}</button>
            {!confirmRelease ? (
              <button type="button" className="toolbtn primary" disabled={!slotOk || !refundOk || busy}
                      onClick={() => setConfirmRelease(true)}>{tr('sam.own.releaseSlot')}</button>
            ) : (
              <div className="alert-banner warn sam-release-warning" role="alert">
                <span className="sam-release-message">
                  {tr('sam.own.warning', { slot: Number(slotId) })}
                </span>
                <div className="sam-actions">
                  <button type="button" className="toolbtn primary" disabled={busy}
                          onClick={() => run('release', false)}>{tr('sam.own.releaseSubmit')}</button>
                  <button type="button" className="toolbtn" disabled={busy} ref={keepReleaseRef}
                          onClick={() => setConfirmRelease(false)}>{tr('sam.own.keep')}</button>
                </div>
              </div>
            )}
          </div>
        </fieldset>
        {last && (
          <dl className="ipp-terms sam-results">
            <dt>{tr('dash.status')}</dt><dd className="mono">{last.status || tr('common.notAvailable')}</dd>
            <dt>{tr('sam.res.op')}</dt><dd className="mono">{last.op || tr('common.notAvailable')}</dd>
            <dt>{tr('sam.res.slot')}</dt><dd className="mono">{last.slot_id ?? tr('common.notAvailable')}</dd>
            {last.refund_atoms != null && <><dt>{tr('sam.res.refund')}</dt><dd className="mono">{String(last.refund_atoms)}</dd></>}
            {last.self_assessed_value_atoms != null && <><dt>{tr('sam.res.value')}</dt><dd className="mono">{String(last.self_assessed_value_atoms)}</dd></>}
            <dt>{tr('sam.res.tx')}</dt><dd className="mono">{last.txid ? shortHash(last.txid, 8, 6) : tr('common.notAvailable')}</dd>
          </dl>
        )}
      </div>
    </Card>
  );
}

// OQ-16 P-2: publish (or clear) on-chain provider meta for a slot this wallet owns.
function SettingsSamSetMeta({ toast }) {
  const [slotId, setSlotId] = React.useState('');
  const [endpoint, setEndpoint] = React.useState('');
  const [termsHash, setTermsHash] = React.useState('');
  const [schemes, setSchemes] = React.useState('0');
  const [label, setLabel] = React.useState('');
  const [clear, setClear] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [last, setLast] = React.useState(null);

  const slotOk = /^\d+$/.test(slotId.trim()) && Number(slotId) >= 2 && Number(slotId) <= 32767;
  const submit = async (dryRun) => {
    if (!window.filamentSam?.setMeta) {
      toast(tr('sam.meta.unavailable'), 'err');
      return;
    }
    const schemeIds = schemes.split(/[\s,]+/).map(s => s.trim()).filter(Boolean).map(Number);
    if (!clear && schemeIds.some(n => !Number.isInteger(n) || n < 0 || n > 255)) {
      toast(tr('sam.meta.schemesBad'), 'err');
      return;
    }
    setBusy(true);
    const req = {
      slot_id: Number(slotId.trim()),
      endpoint: clear ? '' : endpoint.trim(),
      terms_hash_hex: clear ? '' : termsHash.trim(),
      schemes: clear ? undefined : (schemeIds.length ? schemeIds : [0]),
      label: clear ? '' : label.trim(),
      clear: !!clear,
    };
    const r = await window.filamentSam.setMeta(req, { dry_run: !!dryRun });
    setBusy(false);
    if (!r.ok) {
      toast(trServer(r.error) || tr('sam.meta.failed'), 'err');
      return;
    }
    setLast(r.data);
    toast(dryRun
      ? tr('sam.meta.signed', { hash: shortHash(r.data?.meta_hash_hex, 8, 6) })
      : tr('sam.meta.submitted', { txid: shortHash(r.data?.txid, 8, 6) }), 'ok');
  };

  return (
    <Card title={tr('sam.meta.title')}>
      <div className="sam-stack">
        <div className="hint">
          {tr('sam.meta.hint')}
        </div>
        <div className="field">
          <label htmlFor="set-sam-slot">{tr('sam.slotId')}</label>
          <input id="set-sam-slot" className="mono" value={slotId} disabled={busy}
                 onChange={e => setSlotId(e.target.value)} placeholder={tr('sam.meta.slotHolder')} />
        </div>
        <label className="ipp-check sam-check">
          <input type="checkbox" checked={clear} disabled={busy} onChange={e => setClear(e.target.checked)} />{tr('sam.meta.clear')}</label>
        {!clear && (
          <>
            <div className="field">
              <label htmlFor="set-sam-ep">{tr('ipp.endpoint')}</label>
              <input id="set-sam-ep" className="mono" value={endpoint} disabled={busy}
                     onChange={e => setEndpoint(e.target.value)} placeholder="https://provider.example/sam" />
            </div>
            <div className="field">
              <label htmlFor="set-sam-terms">{tr('sam.meta.terms')}</label>
              <input id="set-sam-terms" className="mono" value={termsHash} disabled={busy}
                     onChange={e => setTermsHash(e.target.value)} placeholder={tr('sam.meta.termsHolder')} />
            </div>
            <div className="field">
              <label htmlFor="set-sam-schemes">{tr('ipp.schemes')}</label>
              <input id="set-sam-schemes" aria-describedby="set-sam-schemes-hint" className="mono" value={schemes} disabled={busy}
                     onChange={e => setSchemes(e.target.value)} placeholder="0" />
              <div id="set-sam-schemes-hint" className="hint">{trRich('sam.meta.schemesHint')}</div>
            </div>
            <div className="field">
              <label htmlFor="set-sam-label">{tr('sam.meta.label')}</label>
              <input id="set-sam-label" value={label} disabled={busy}
                     onChange={e => setLabel(e.target.value)} placeholder={tr('sam.meta.labelHolder')} />
            </div>
          </>
        )}
        <div className="sam-actions">
          <button type="button" className="toolbtn" disabled={!slotOk || busy || (!clear && !endpoint.trim())}
                  onClick={() => submit(true)}>{tr('sam.dryRun')}</button>
          <button type="button" className="toolbtn primary" disabled={!slotOk || busy || (!clear && !endpoint.trim())}
                  onClick={() => submit(false)}>{tr('sam.submit')}</button>
        </div>
        {last && (
          <dl className="ipp-terms sam-results">
            <dt>{tr('dash.status')}</dt><dd className="mono">{last.status || tr('common.notAvailable')}</dd>
            <dt>{tr('sam.res.meta')}</dt><dd className="mono">{last.meta_hash_hex ? shortHash(last.meta_hash_hex, 8, 6) : tr('common.notAvailable')}</dd>
            <dt>{tr('sam.res.txid')}</dt><dd className="mono">{last.txid ? shortHash(last.txid, 8, 6) : tr('common.notAvailable')}</dd>
          </dl>
        )}
      </div>
    </Card>
  );
}

// POL-5 / POL-6: issuer URLs, verifying keys, pack id, optional entitlement.
// GET never returns the entitlement token — leave the field blank to keep the prior value.
function SettingsSamPolicy({ toast }) {
  const [cfg, setCfg] = React.useState(null);
  const [urls, setUrls] = React.useState('');
  const [issuerPks, setIssuerPks] = React.useState('');
  const [pack, setPack] = React.useState('');
  const [entitlement, setEntitlement] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [archiveBusy, setArchiveBusy] = React.useState(false);
  const [archiveErr, setArchiveErr] = React.useState(null);
  const [archiveHead, setArchiveHead] = React.useState(null);
  const [archiveEntries, setArchiveEntries] = React.useState(null);
  const [archiveMirror, setArchiveMirror] = React.useState(null);
  const isTauri = typeof window !== 'undefined' && !!window.__TAURI__;

  const configuredUrls = React.useMemo(
    () => [...new Set(urls.split(/[\s,]+/).map(x => x.trim().replace(/\/+$/, '')).filter(Boolean))],
    [urls],
  );

  const loadArchive = React.useCallback(async () => {
    if (!window.filamentSamPolicy || !configuredUrls.length) {
      setArchiveHead(null);
      setArchiveEntries(null);
      setArchiveMirror(null);
      setArchiveErr(null);
      return;
    }
    setArchiveBusy(true);
    setArchiveErr(null);
    try {
      const [headR, listR] = await Promise.all([
        window.filamentSamPolicy.archiveHead(),
        window.filamentSamPolicy.archiveList({ after: 0, limit: 16 }),
      ]);
      if (!headR?.ok && !listR?.ok) {
        throw new Error(headR?.error || listR?.error || tr('pol.unavailable'));
      }
      const headWrap = headR?.ok ? headR.data : null;
      const listWrap = listR?.ok ? listR.data : null;
      const headBody = headWrap && headWrap.body != null ? headWrap.body : headWrap;
      const listBody = listWrap && listWrap.body != null ? listWrap.body : listWrap;
      setArchiveMirror((headWrap && headWrap.mirror) || (listWrap && listWrap.mirror) || configuredUrls[0] || null);
      setArchiveHead(headBody || null);
      setArchiveEntries(Array.isArray(listBody && listBody.entries) ? listBody.entries : (listR?.ok ? [] : null));
      if (!headR?.ok || !listR?.ok) {
        setArchiveErr(trServer(headR?.error || listR?.error) || tr('pol.partial'));
      }
    } catch (e) {
      setArchiveHead(null);
      setArchiveEntries(null);
      setArchiveMirror(null);
      setArchiveErr(trServer(e && e.message ? e.message : e));
    } finally {
      setArchiveBusy(false);
    }
  }, [configuredUrls]);

  React.useEffect(() => {
    let live = true;
    fetchConfig().then(c => {
      if (!live || !c) return;
      setCfg(c);
      setUrls((c.sam_policy_urls || []).join('\n'));
      setIssuerPks((c.sam_policy_issuer_pks || []).join('\n'));
      setPack(c.sam_policy_pack || '');
      setEntitlement('');
    });
    return () => { live = false; };
  }, []);

  React.useEffect(() => {
    if (!cfg) return;
    loadArchive();
  }, [cfg, loadArchive]);

  const save = async () => {
    if (!cfg) return;
    const sam_policy_urls = configuredUrls;
    const sam_policy_issuer_pks = [...new Set(issuerPks.split(/[\s,]+/).map(x => x.trim()).filter(Boolean))];
    const next = {
      ...cfg,
      sam_policy_urls,
      sam_policy_issuer_pks,
      sam_policy_pack: pack.trim(),
      // Empty string → server / Tauri keep the previously stored token.
      sam_policy_entitlement: entitlement.trim(),
    };
    setBusy(true);
    try {
      if (isTauri) {
        await window.__TAURI__.core.invoke('post_config', { cfg: next });
      } else if (!(await postConfig(next))) {
        throw new Error(tr('set.nodeRefused'));
      }
      setCfg({ ...next, sam_policy_entitlement: '' });
      setEntitlement('');
      toast(tr('pol.saved'), 'ok');
    } catch (e) {
      toast(String(e), 'err');
    } finally {
      setBusy(false);
    }
  };

  const headSeq = archiveHead && (archiveHead.seq != null || archiveHead.empty)
    ? (archiveHead.empty ? 0 : archiveHead.seq)
    : null;
  const headHash = archiveHead && archiveHead.entry_hash_hex ? archiveHead.entry_hash_hex : null;

  return (
    <Card title={tr('pol.title')}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div className="field">
          <label htmlFor="set-sam-urls">{tr('pol.urls')}</label>
          <textarea id="set-sam-urls" rows={2} value={urls} disabled={!cfg || busy}
                    onChange={e => setUrls(e.target.value)}
                    placeholder="https://policy.example/v1"
                    className="mono" style={{ fontSize:12, resize:'vertical' }} />
          <div className="hint">
            {trRich('pol.urlsHint', { path: '/epoch/{e}' })}
          </div>
        </div>
        <div className="field">
          <label htmlFor="set-sam-pks">{tr('pol.keys')}</label>
          <textarea id="set-sam-pks" rows={2} value={issuerPks} disabled={!cfg || busy}
                    onChange={e => setIssuerPks(e.target.value)}
                    placeholder={tr('pol.keysHolder')}
                    className="mono" style={{ fontSize:12, resize:'vertical' }} />
          <div className="hint">{tr('pol.keysHint')}</div>
        </div>
        <div className="field">
          <label htmlFor="set-sam-pack">{tr('pol.pack')}</label>
          <input id="set-sam-pack" type="text" value={pack} disabled={!cfg || busy}
                 onChange={e => setPack(e.target.value)}
                 placeholder={tr('pol.packHolder')}
                 className="mono" style={{ fontSize:12 }} />
          <div className="hint">{trRich('pol.packHint', { path: '/pack/{id}/epoch/{e}' })}</div>
        </div>
        <div className="field">
          <label htmlFor="set-sam-ent">{tr('pol.token')}</label>
          <input id="set-sam-ent" type="password" value={entitlement} disabled={!cfg || busy}
                 onChange={e => setEntitlement(e.target.value)}
                 placeholder={tr('pol.tokenHolder')}
                 autoComplete="off"
                 className="mono" style={{ fontSize:12 }} />
          <div className="hint">
            {tr('pol.tokenHint')}{!cfg && ` ${tr('set.noNode')}`}
          </div>
        </div>
        <div>
          <button type="button" className="toolbtn primary" onClick={save} disabled={!cfg || busy}>
            <Icon name="check" size={12}/> {tr('pol.save')}</button>
        </div>

        <div className="field" aria-live="polite">
          <label>{tr('pol.archive')}</label>
          {!configuredUrls.length ? (
            <div className="hint">{tr('pol.archiveNone')}</div>
          ) : (
            <>
              <div className="hint">
                {trRich('pol.archiveHint', { path: '/sam/policy/archive*', command: 'sam-policy-server archive-verify' })}
                {archiveMirror ? <> {trRich('pol.mirror', { url: archiveMirror })}</> : null}
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 6 }}>
                <button type="button" className="toolbtn" onClick={loadArchive} disabled={archiveBusy || busy}>
                  {archiveBusy ? tr('pol.archiveLoading') : tr('pol.archiveRefresh')}
                </button>
                {archiveMirror ? (
                  <>
                    <a className="mono" href={`${archiveMirror}/archive`} target="_blank" rel="noreferrer">/archive</a>
                    <a className="mono" href={`${archiveMirror}/archive/head`} target="_blank" rel="noreferrer">/archive/head</a>
                  </>
                ) : null}
              </div>
              {archiveErr && (
                <div className="alert-banner bad" role="alert" style={{ marginTop: 8 }}>
                  <div className="body ipp-break">{archiveErr}</div>
                </div>
              )}
              <div className="summary-list" role="status" style={{ marginTop: 8 }}>
                <div className="summary-row">
                  <span className="k">{tr('pol.headSeq')}</span>
                  <span className="v mono">{headSeq == null ? tr('common.notAvailable') : String(headSeq)}</span>
                </div>
                <div className="summary-row">
                  <span className="k">{tr('pol.headHash')}</span>
                  <span className="v mono ipp-break">{headHash ? shortHash(headHash, 8, 6) : tr('common.notAvailable')}</span>
                </div>
              </div>
              {Array.isArray(archiveEntries) && archiveEntries.length > 0 && (
                <div className="table-wrap" style={{ marginTop: 8, overflowX: 'auto' }}>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th scope="col">{tr('pol.col.seq')}</th>
                        <th scope="col">{tr('pol.col.epoch')}</th>
                        <th scope="col">{tr('pol.col.pack')}</th>
                        <th scope="col">{tr('pol.col.hash')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {archiveEntries.map((e) => (
                        <tr key={String(e.seq)}>
                          <td className="mono">{e.seq}</td>
                          <td className="mono">{e.epoch}</td>
                          <td className="mono">{e.pack || '—'}</td>
                          <td className="mono">{e.entry_hash_hex ? shortHash(e.entry_hash_hex, 8, 6) : tr('common.notAvailable')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {Array.isArray(archiveEntries) && archiveEntries.length === 0 && !archiveBusy && !archiveErr && (
                <div className="hint" style={{ marginTop: 6 }}>{tr('pol.archiveEmpty')}</div>
              )}
            </>
          )}
        </div>
      </div>
    </Card>
  );
}

// FIL-GENESIS-2: the network genesis file the desktop app trusts. Compare the chain identity
// with the one the network publishes before trusting the chain.
function SettingsGenesis({ toast }) {
  const isTauri = typeof window !== 'undefined' && !!window.__TAURI__;
  const [st, setSt]     = React.useState(null);
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef(null);

  const refresh = React.useCallback(async () => {
    if (!isTauri) return;
    try { setSt(await window.__TAURI__.core.invoke('genesis_status')); }
    catch (e) { console.debug('genesis_status', e); }
  }, [isTauri]);
  React.useEffect(() => { refresh(); }, [refresh]);

  const onFile = async (e) => {
    const f = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!f) return;
    setBusy(true);
    try {
      const tomlText = await f.text();
      const next = await window.__TAURI__.core.invoke('genesis_import', { tomlText });
      setSt(next);
      toast(next.pending_restart ? tr('gen.saved') : tr('gen.loadedToast'), 'ok');
    } catch (err) {
      toast(String(err), 'err');
    } finally {
      setBusy(false);
    }
  };

  const idRow = (key, id) => (
    <div style={{ display:'flex', flexDirection:'column', gap:2 }}>
      <span style={{ color:'var(--fg-5)' }}>{tr(key, { network: id.network })}</span>
      <span style={{ wordBreak:'break-all', color:'var(--fg-1)' }}>{id.chain_identity}</span>
    </div>
  );

  return (
    <Card title={tr('gen.title')} right={st ? (
      <Pill kind={st.loaded ? 'ok' : 'warn'}>{st.loaded ? tr('gen.loaded') : tr('gen.none')}</Pill>
    ) : null}>
      <div style={{ display:'flex', flexDirection:'column', gap:12, fontSize:12.5 }}>
        {!isTauri ? (
          <div className="hint">
            {trRich('gen.binary', { option: '--genesis <file>' })}
          </div>
        ) : (
          <>
            <div className="hint">
              {tr('gen.hint')}
            </div>
            <div style={{ fontFamily:'var(--font-mono)', fontSize:11.5, display:'flex', flexDirection:'column', gap:8 }}>
              {st && st.loaded ? idRow('gen.identity', st.loaded)
                : <span style={{ color:'var(--warn)' }}>{tr('gen.noChain')}</span>}
              {st && st.pending_restart && (
                <div style={{ color:'var(--warn)' }}>
                  {idRow('gen.pending', st.pending_restart)}
                </div>
              )}
              {st && st.path && <span dir="ltr" style={{ color:'var(--fg-5)' }}>{st.path}</span>}
            </div>
            <div>
              <input ref={fileRef} type="file" accept=".toml,text/plain" onChange={onFile}
                     className="cnt-sr-only" aria-label={tr('gen.file')} />
              <button type="button" className="toolbtn" disabled={busy} onClick={() => fileRef.current?.click()}>
                <Icon name="lock" size={12}/> {busy ? tr('gen.checking') : tr('gen.import')}
              </button>
            </div>
          </>
        )}
      </div>
    </Card>
  );
}

function ViewSettings({ state, toast, tweaks, setTweaks, onSetup }) {
  const [endpoint, setEndpoint] = React.useState('');
  const [network,  setNetwork]  = React.useState(state.network || 'testnet1');
  const [density,  setDensity]  = React.useState(tweaks.density || 'regular');
  const [mcpClients, setMcpClients] = React.useState([]);
  const [mcpAgreement, setMcpAgreement] = React.useState(null);
  const [mcpWrites, setMcpWrites] = React.useState(null);
  const [showAgreement, setShowAgreement] = React.useState(false);

  const SCENARIOS = ['synced', 'syncing', 'bootstrapping', 'fork', 'pending', 'empty'];
  const isTauri = typeof window !== 'undefined' && !!window.__TAURI__;

  const refreshMcp = React.useCallback(async () => {
    if (!isTauri) return;
    try {
      const [clients, agreement, writes] = await Promise.all([
        window.__TAURI__.core.invoke('mcp_list_clients'),
        window.__TAURI__.core.invoke('mcp_get_agreement'),
        window.__TAURI__.core.invoke('mcp_writes_status'),
      ]);
      setMcpClients(clients || []);
      setMcpAgreement(agreement || null);
      setMcpWrites(writes || null);
    } catch (e) {
      // Bridge unavailable on some platforms — leave empty.
      console.debug('mcp settings refresh', e);
    }
  }, [isTauri]);

  React.useEffect(() => { refreshMcp(); }, [refreshMcp]);

  const revokeClient = async (instanceId, name) => {
    if (!isTauri) return;
    try {
      await window.__TAURI__.core.invoke('mcp_revoke_client', { instanceId });
      toast(tr('set.mcp.revoked', { name }), 'ok');
      refreshMcp();
    } catch (e) {
      toast(String(e), 'err');
    }
  };

  const save = () => {
    setTweaks(prev => ({ ...prev, density, network }));
    toast(tr('set.saved'), 'ok');
  };

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:18, maxWidth:560 }}>
      <Card title={tr('common.language')}>
        <div className="field">
          <LanguageSelect id="set-language" />
          {currentLocale() !== 'en' && <div className="hint">{tr('settings.languageNote')}</div>}
        </div>
      </Card>

      <Card title={tr('set.node')}>
        <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
          <div className="field">
            <label>{tr('set.api')}</label>
            <input value={endpoint} onChange={e=>setEndpoint(e.target.value)}
                   placeholder="http://127.0.0.1:7380"
                   className="mono" style={{ fontSize:12 }} />
            <div className="hint">{tr('set.apiHint')}</div>
          </div>
          <div style={{ display:'flex', gap:8 }}>
            <button className="toolbtn primary" onClick={()=>toast(tr('set.testOk'), 'ok')}>
              <Icon name="sync" size={12}/> {tr('set.test')}</button>
          </div>
        </div>
      </Card>

      <SettingsGenesis toast={toast} />

      <SettingsDataSources toast={toast} />

      <SettingsSamPolicy toast={toast} />

      <SettingsSamRent toast={toast} />

      <SettingsSamSetMeta toast={toast} />

      <SettingsSamOwnerOps toast={toast} />

      <Card title={tr('app.nav.network')}>
        <div className="field">
          <label>{tr('app.nav.network')}</label>
          <select value={network} onChange={e=>{ setNetwork(e.target.value); setTweaks(p=>({...p,network:e.target.value})); }}>
            <option value="mainnet">Mainnet</option>
            <option value="testnet1">Testnet 1</option>
            <option value="testnet2">Testnet 2</option>
            <option value="testnet3">Testnet 3</option>
            <option value="devnet">Devnet</option>
          </select>
          <div className="hint">{tr('set.networkHint')}</div>
        </div>
      </Card>

      <Card title={tr('set.display')}>
        <div className="field">
          <label>{tr('set.density')}</label>
          <select value={density} onChange={e=>setDensity(e.target.value)}>
            <option value="compact">{tr('set.density.compact')}</option>
            <option value="regular">{tr('set.density.regular')}</option>
            <option value="comfy">{tr('set.density.comfy')}</option>
          </select>
        </div>
      </Card>

      <Card title={tr('set.sandbox')} right={<Pill kind="acc">{tr('set.devOnly')}</Pill>}>
        <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
          <div className="field">
            <label>{tr('set.scenario')}</label>
            <div className="scenario-strip" style={{ flexWrap:'wrap' }}>
              {SCENARIOS.map(s => (
                <span key={s} className={`scenario-chip ${tweaks.scenario === s ? 'active' : ''}`}
                      onClick={()=>setTweaks(p=>({...p,scenario:s}))}>
                  {tr(`set.scenario.${s}`)}
                </span>
              ))}
            </div>
          </div>
          <div className="field">
            <label>{tr('set.shardCount')}</label>
            <select value={tweaks.chainCount} onChange={e=>setTweaks(p=>({...p,chainCount:+e.target.value}))}>
              {[2,4,8,16].map(n=><option key={n} value={n}>{tr('set.shardOption', { n })}</option>)}
            </select>
          </div>
          {onSetup && (
            <div style={{ marginTop:4 }}>
              <button className="wiz-btn" onClick={onSetup}>{tr('set.setupAgain')}</button>
            </div>
          )}
        </div>
      </Card>

      <Card title={tr('set.mcp.title')} right={mcpWrites ? (
        <Pill kind={mcpWrites.writes_enabled ? 'ok' : 'warn'}>
          {mcpWrites.writes_enabled ? tr('set.mcp.on') : tr('set.mcp.off')}
        </Pill>
      ) : null}>
        <div style={{ display:'flex', flexDirection:'column', gap:12, fontSize:12.5 }}>
          <div className="hint">
            {tr('set.mcp.hint')}
          </div>
          {mcpAgreement ? (
            <div style={{ fontSize:11.5, color:'var(--fg-3)' }}>
              <div><span style={{color:'var(--fg-5)'}}>{tr('set.mcp.agreement')}</span> {mcpAgreement.agreement_id}</div>
              <div>
                <span style={{color:'var(--fg-5)'}}>{tr('set.mcp.install')}</span>{' '}
                {mcpAgreement.install_accepted
                  ? tr('set.mcp.accepted', { time: mcpAgreement.install_accepted_at || '' })
                  : tr('set.mcp.notAccepted')}
              </div>
              {mcpWrites && !mcpWrites.writes_enabled ? (
                <div style={{ marginTop:6, color:'var(--warn, #c90)' }}>
                  {tr('set.mcp.disabled', { file: 'policy_v0.json', rule: 'caller_kind=mcp' })}
                  {mcpWrites.missing_capabilities?.length ? ` ${tr('set.mcp.missing', { list: mcpWrites.missing_capabilities.join(', ') })}` : ''}
                </div>
              ) : null}
              <div style={{ marginTop:8, display:'flex', gap:8 }}>
                <button type="button" className="toolbtn" onClick={() => setShowAgreement(s => !s)}>
                  {showAgreement ? tr('set.mcp.hide') : tr('set.mcp.reread')}
                </button>
                <button type="button" className="toolbtn" onClick={refreshMcp}>{tr('ipp.refresh')}</button>
              </div>
              {showAgreement ? (
                <pre style={{
                  whiteSpace:'pre-wrap', marginTop:8, padding:10, borderRadius:8,
                  background:'var(--bg-2)', maxHeight:200, overflow:'auto', fontSize:11,
                }} lang="en" dir="ltr">{mcpAgreement.body}</pre>
              ) : null}
            </div>
          ) : (
            <div className="hint">{isTauri ? tr('common.loading') : tr('set.mcp.desktop')}</div>
          )}
          {mcpClients.length > 0 ? (
            <div style={{ display:'flex', flexDirection:'column', gap:8 }}>
              {mcpClients.map(c => (
                <div key={c.instance_id} style={{
                  display:'flex', justifyContent:'space-between', alignItems:'center',
                  gap:10, padding:'8px 10px', borderRadius:8, background:'var(--bg-2)',
                }}>
                  <div style={{ fontSize:11.5, minWidth:0 }}>
                    <div style={{ color:'var(--fg-1)', fontWeight:600 }}>{c.client_name}</div>
                    <div style={{ color:'var(--fg-5)', overflow:'hidden', textOverflow:'ellipsis' }}>
                      {c.caller_id}
                    </div>
                    <div style={{ color:'var(--fg-5)' }}>
                      {tr('set.mcp.accepted', { time: c.accepted_at })}
                      {c.last_seen ? ` · ${tr('set.mcp.seen', { time: c.last_seen })}` : ''}
                    </div>
                  </div>
                  <button type="button" className="toolbtn" onClick={() => revokeClient(c.instance_id, c.client_name)}>{tr('set.mcp.revoke')}</button>
                </div>
              ))}
            </div>
          ) : (
            <div className="hint">{tr('set.mcp.none')}</div>
          )}
        </div>
      </Card>

      <Card title={tr('set.about')}>
        <div style={{ display:'flex', flexDirection:'column', gap:6, fontSize:12, color:'var(--fg-3)' }}>
          <div><span style={{color:'var(--fg-5)'}}>{tr('set.about.version')}</span>   <span dir="ltr">{state.version || '—'}</span></div>
          <div><span style={{color:'var(--fg-5)'}}>{tr('app.nav.network')}</span>   {state.network || '—'}</div>
          <div><span style={{color:'var(--fg-5)'}}>{tr('set.about.started')}</span>    {state.uptime_start != null ? fmtAgo((Date.now() - state.uptime_start) / 1000) : '—'}</div>
          <div><span style={{color:'var(--fg-5)'}}>{tr('set.about.backend')}</span>   <span dir="auto">{state._backendUrl || tr('set.about.mock')}</span></div>
          <div><span style={{color:'var(--fg-5)'}}>{tr('set.about.brand')}</span>     Filament · HCRN</div>
        </div>
      </Card>

      <button className="toolbtn primary" onClick={save} style={{ width:'fit-content' }}>
        <Icon name="check" size={13}/> {tr('set.save')}</button>
    </div>
  );
}
