// src/view-providers.jsx — Instant payment providers (IPP): the Providers view and the open-balance dialog.
// Data, helpers and shared rows live in ipp-shared.jsx.
// Payer / Merchant switch: Balances, Payments, Providers (KYC) vs Incoming, Providers
// (compliance), Accept & settlement. Units: Beacon Coin on the beacon, Shard Coin on shards.
// Each slot is an escrow output; from H the payer recovers alone (witness 0x03).
// The wallet backs up the 68-byte policy (not secret).
// Balances are live when a Filament backend answers (ipp-live.jsx); without one the tabs show mock data.

// ── Balances tab ──────────────────────────────────────────────────────────────

// NH-D: the last tip at which the wallet still starts an instant payment on this escrow
// (H − (max_W + R + SAFE_WINDOW) − 1, from the backend). After it only recovery from H is left.
function IppLastPayLine({ bal, tip }) {
  const key = bal.lastPayTip == null ? 'ipp.lastPay.none' : tip == null ? 'ipp.lastPay.unsynced'
    : tip <= bal.lastPayTip ? 'ipp.lastPay.left' : 'ipp.lastPay.passed';
  return <div className="hint ipp-last-pay">{tr(key, {
    height: `#${fmtHeight(bal.lastPayTip)}`,
    time: tip == null || bal.lastPayTip == null ? '' : ippBlocksToText(bal.lastPayTip - tip, bal.isBeacon),
  })}</div>;
}

function IppBalanceCard({ bal, tips, onRecover, onBackup, onTopUp, onRefresh, toast }) {
  const p = bal.live ? null : ippProvider(bal.provider);
  const name = p?.name || bal.providerName;
  const [funding, setFunding] = React.useState(false);
  // Live rows use the backend's verified tip only; without one the heights below read n/a.
  const tip = bal.live ? bal.tipHeight : ippMockTip(tips, bal.isBeacon, bal.shardId);
  const left = tip == null ? null : bal.unlockH - tip;
  const sum = (st) => bal.slots.filter(s => st.includes(s.state)).reduce((a, s) => a + s.amount, 0);
  const available = sum(['available']);
  const reserved  = sum(['reserved']);
  const confirming = sum(['confirming']);
  // From H every remaining slot is recoverable with the payer's own signature (ESC-3).
  const unlocked = left != null && left <= 0;
  const recoverable = unlocked ? sum(['available', 'reserved', 'recoverable']) : sum(['recoverable']);
  const nearUnlock = bal.live ? bal.escrowState === 'closing' : left > 0 && left < (p?.margin || 0) * 2;
  const canTopUp = left > (p?.margin || 0);
  const heldAlert = bal.live && (bal.payments || []).some(x => IPP_HELD_ALERT[x.state] === 'bad') ? 'bad'
    : bal.live && (bal.payments || []).some(x => IPP_HELD_ALERT[x.state]) ? 'warn' : null;
  const removeSlot = async (s) => {
    const r = await window.filamentEscrow.removeOutpoint(bal.id, s.outpoint.height, s.outpoint.output_idx);
    if (!r.ok) toast(tr('ipp.slot.removeFailed', { error: trServer(r.error) }), 'err');
    onRefresh();
  };

  return (
    <div className="card ipp-bal">
      <div className="ipp-bal-head">
        <div className="ipp-identity">
          <div className="ipp-bal-title" dir="auto">{name}</div>
          <div className="hint ipp-chain">{tr('ipp.card.unlock', { chain: ippChainName(bal.isBeacon, bal.shardId), height: `#${fmtHeight(bal.unlockH)}` })}
            {' '}({left == null ? tr('ipp.notSynced') : left > 0 ? ippBlocksToText(left, bal.isBeacon) : tr('ipp.card.reached')})</div>
          {bal.live && <IppLastPayLine bal={bal} tip={tip} />}
          {bal.live && (
            <dl className="ipp-terms ipp-prov-meta">
              {bal.providerSlotId != null && <><dt>{tr('ipp.samSlot')}</dt><dd className="mono">{bal.providerSlotId}</dd></>}
              {(bal.schemes || []).length > 0 && (
                <><dt>{tr('ipp.schemes')}</dt><dd>{ippFlowLabel(bal.schemes)}</dd></>
              )}
              {bal.endpointSource && (
                <><dt>{tr('ipp.endpoint')}</dt><dd>{ippEndpointSourceLabel(bal.endpointSource)}{bal.providerUrl ? <> · <span className="mono">{bal.providerUrl}</span></> : null}</dd></>
              )}
              {bal.termsHash && <><dt>{tr('ipp.termsHash')}</dt><dd className="mono">{shortHash(bal.termsHash, 8, 6)}</dd></>}
              {bal.metaHash && <><dt>{tr('ipp.metaHash')}</dt><dd className="mono">{shortHash(bal.metaHash, 8, 6)}</dd></>}
            </dl>
          )}
        </div>
        <div className="ipp-bal-pills">
          {bal.live && <Pill kind="ok">{tr('ipp.badge.s0')}</Pill>}
          {bal.policyBackedUp ? <Pill kind="ok">{tr('ipp.card.backedUp')}</Pill> : <Pill kind="warn">{tr('ipp.card.notBackedUp')}</Pill>}
          {nearUnlock && <Pill kind="warn">{tr('ipp.card.noNew')}</Pill>}
          {heldAlert && <Pill kind={heldAlert}>{heldAlert === 'bad' ? tr('ipp.card.heldAtRisk') : tr('ipp.card.heldLate')}</Pill>}
        </div>
      </div>

      <div className="ipp-bal-sums">
        <div><div className="k-label">{tr('ipp.card.available')}</div><div className="ipp-sum">{ippAmt(available, bal.isBeacon)}</div></div>
        <div><div className="k-label">{tr('ipp.card.reserved')}</div><div className="ipp-sum dim">{ippAmt(reserved, bal.isBeacon)}</div></div>
        {confirming > 0 && <div><div className="k-label">{tr('ipp.card.confirming')}</div><div className="ipp-sum dim">{ippAmt(confirming, bal.isBeacon)}</div></div>}
        {recoverable > 0 && <div><div className="k-label">{tr('ipp.card.recoverable')}</div><div className="ipp-sum ok">{ippAmt(recoverable, bal.isBeacon)}</div></div>}
      </div>

      {bal.live && bal.slots.length === 0 && (
        <div className="hint">{trRich('ipp.card.noFunding', { address: bal.policyHash }, { a: c => <span className="mono ipp-break">{c}</span> })}</div>
      )}
      <ul className="ipp-slots" aria-label={tr('ipp.slot.listLabel', { name })}>
        {bal.slots.map((s, i) => {
          const st = unlocked && (s.state === 'available' || s.state === 'reserved') ? 'recoverable' : s.state;
                    return (
            <li key={s.id} className={`ipp-slot ${st}`}>
              <span className="ipp-slot-n">{tr('ipp.slot.n', { n: i + 1 })}</span>
              <span className="mono ipp-slot-amount">{ippAmt(s.amount, bal.isBeacon)}</span>
              <Pill kind={SLOT_KIND[st]}>{tr(`ipp.slot.${st}`)}</Pill>
              {bal.live && <button type="button" className="toolbtn ghost ipp-slot-rm" title={tr('ipp.slot.forgetHint')}
                                   aria-label={tr('ipp.slot.forgetN', { n: i + 1, id: s.id })} onClick={() => removeSlot(s)}><Icon name="close" size={12} /></button>}
            </li>
          );
        })}
      </ul>

      {!bal.policyBackedUp && (
        <div className="ipp-warn">
          <span aria-hidden="true"><Icon name="alert" size={14} /></span>
          <span>{tr('ipp.card.backupWhy')}</span>
        </div>
      )}

      <div className="ipp-bal-actions">
        {recoverable > 0 && <button type="button" className="toolbtn primary" onClick={() => onRecover(bal)}>{tr('ipp.card.recover', { amount: ippAmt(recoverable, bal.isBeacon) })}</button>}
        {!bal.policyBackedUp && <button type="button" className="toolbtn" onClick={() => onBackup(bal)}>{tr('ipp.card.backup')}</button>}
        {bal.live
          ? <button type="button" className="toolbtn ghost" aria-expanded={funding} onClick={() => setFunding(f => !f)}>{tr('ipp.fund.open')}</button>
          : <button type="button" className="toolbtn ghost" disabled={!canTopUp}
                    title={canTopUp ? tr('ipp.topup.hint') : tr('ipp.topup.tooLate')}
                    onClick={() => canTopUp && onTopUp?.(bal)}>{tr('ipp.topup.button')}</button>}
      </div>
      {bal.live && <IppHeldPayments bal={bal} toast={toast} onRefresh={onRefresh} />}
      {bal.live && funding && <IppFundingForm bal={bal} toast={toast} onAdded={() => { setFunding(false); onRefresh(); }} />}
      {bal.live && bal.providerUrl && <IppProviderPanel bal={bal} toast={toast} onDone={onRefresh} />}
    </div>
  );
}

function IppBalancesTab({ balances, setBalances, tips, toast, onOpen, onTopUp, openRef, onRefresh }) {
  const totals = {};
  balances.forEach(b => {
    const u = ippUnit(b.isBeacon);
    totals[u] = totals[u] || { avail:0, locked:0 };
    b.slots.forEach(s => { if (s.state === 'available') totals[u].avail += s.amount; else if (s.state !== 'paid') totals[u].locked += s.amount; });
  });

  const recover = async (bal) => {
    if (bal.live) { if (await ippLiveRecover(bal, toast)) onRefresh(); return; }
    const unlocked = bal.unlockH - ippMockTip(tips, bal.isBeacon, bal.shardId) <= 0;
    const keep = (s) => unlocked ? s.state === 'reserved' || s.state === 'confirming' : s.state !== 'recoverable';
    setBalances(bs => bs.map(b => b.id !== bal.id ? b : { ...b, slots: b.slots.filter(keep) }).filter(b => b.slots.length));
    toast(tr('ipp.mock.recover'), 'ok');
  };
  const backup = async (bal) => {
    if (bal.live) { if (await ippBackupPolicies(toast)) onRefresh(); return; }
    setBalances(bs => bs.map(b => b.id === bal.id ? { ...b, policyBackedUp:true } : b));
    toast(tr('ipp.mock.backup'), 'ok');
  };

  return (
    <>
      <div className="ipp-kpis">
        {Object.entries(totals).map(([u, t]) => (
          <KPI key={u} label={tr('ipp.kpi.prepaid', { unit: u })} value={<span dir="ltr">{t.avail.toLocaleString()} {u}</span>}
               sub={tr('ipp.kpi.prepaidSub', { amount: `${t.locked.toLocaleString()} ${u}` })} />
        ))}
        <div className="ipp-kpi-action">
          <button type="button" ref={openRef} className="btn-primary" onClick={onOpen}><Icon name="plus" size={12} /> {tr('ipp.open.button')}</button>
          <div className="hint">{tr('ipp.card.recoverHint')}</div>
        </div>
      </div>
      {balances.length === 0
        ? <div className="empty-state">{tr('ipp.bal.none')}</div>
        : <div className="ipp-bal-grid">{balances.map(b => (
            <IppBalanceCard key={b.id} bal={b} tips={tips} onRecover={recover} onBackup={backup} onTopUp={onTopUp}
                            onRefresh={onRefresh} toast={toast} />
          ))}</div>}
    </>
  );
}

// ── Payments tab ──────────────────────────────────────────────────────────────

function IppPaymentsTab({ payments, setPayments, tips, onReleased, toast, live, onRefresh }) {
  const update = (id, patch) => setPayments(ps => ps.map(x => x.id === id ? { ...x, ...patch } : x));
  const delivered = (pay) => {
    if (pay.live) return;
    update(pay.id, { providerStep:'released', chainStep:'broadcast' });
    toast(tr('ipp.mock.released'), 'ok');
    setTimeout(() => onReleased(pay), 1500);
    setTimeout(() => update(pay.id, { chainStep:'in_block' }), 1500);
    setTimeout(() => update(pay.id, { chainStep:'confirmed', txid:'a7c3e19b04d2f65810ee3b7c9a0d5f21' }
      ), 3500);
    if (pay.mode === 'fiat') setTimeout(() => update(pay.id, { providerStep:'fiat_paid', fiatRef:'SEPA NW-88214' }), 5000);
  };
  const report = async (pay) => {
    if (pay.live) {
      const reason = window.prompt(tr('ipp.report.ask', { id: pay.id }), '');
      if (reason === null) return;
      const r = await window.filamentIpp.dispute(pay.escrowId, { payment_request_id: pay.id, reason });
      if (!r.ok) { toast(tr('ipp.report.failed', { error: trServer(r.error) }), 'err'); return; }
      toast(tr('ipp.report.done', { ref: r.data.case_ref }), 'ok');
      onRefresh?.();
      return;
    }
    update(pay.id, { providerStep:'disputed', caseRef:'NW-2026-10-0' + Math.floor(100 + Math.random() * 900) });
    toast(tr('ipp.mock.dispute'), 'warn');
  };
  const [viewing, setViewing] = React.useState(null);
  if (payments.length === 0) {
    return (
      <div className="empty-state" role="status">
        {live
          ? tr('ipp.payments.noneLive')
          : tr('ipp.payments.none')}
      </div>
    );
  }
  return (
    <>
      <div className="stack ipp-pay-list">{payments.map(p => (
        <IppPaymentRow key={p.id} pay={p} tips={tips} variant="payer"
                       onMarkDelivered={delivered} onReport={report} onViewCommitment={setViewing} />
      ))}</div>
      {viewing && <IppCommitmentDialog pay={viewing.pay} opener={viewing.opener} toast={toast} onClose={() => setViewing(null)} />}
    </>
  );
}

function IppIncomingTab({ incoming, setIncoming, tips, onMirrorReleased, toast, live }) {
  const [viewing, setViewing] = React.useState(null);
  const [inbox, setInbox] = React.useState(null);
  const [liveErr, setLiveErr] = React.useState('');
  const [busyId, setBusyId] = React.useState('');
  const update = (id, patch) => setIncoming(rs => rs.map(x => x.id === id ? { ...x, ...patch } : x));
  const account = usePaymentAccount();
  const loadInbox = React.useCallback(async () => {
    if (!live || !window.filamentIpp?.merchantInbox) return;
    const r = await window.filamentIpp.merchantInbox();
    if (!r.ok) {
      setLiveErr(trServer(r.error) || tr('ipp.inbox.unavailable'));
      setInbox(prev => prev ?? []);
      return;
    }
    setLiveErr('');
    setInbox(r.data || []);
  }, [live, account]);
  // Each load asks the wallet's nodes about the payments, so it runs on its own clock, not on every new tip.
  React.useEffect(() => {
    setInbox(null);
    loadInbox();
    if (!live) return undefined;
    const t = setInterval(loadInbox, 15_000);
    return () => clearInterval(t);
  }, [live, loadInbox]);

  if (live) {
    const rows = ippLiveIncomingFromInbox(inbox || [], tips);
    const loading = inbox === null;
    const deliveredLive = async (pay) => {
      if (busyId) return;
      setBusyId(pay.id);
      const r = await window.filamentIpp.deliveryConfirm({
        provider_url: pay.providerUrl,
        provider_pk_hex: pay.providerPkHex,
        payment_request_id: pay.id,
      });
      setBusyId('');
      if (!r.ok) { toast(tr('ipp.deliver.failed', { error: trServer(r.error) }), 'err'); return; }
      toast(tr('ipp.deliver.doneTxid', { txid: shortHash(r.data.txid_hex) }), 'ok');
      await loadInbox();
    };
    if (loading) {
      return <div className="empty-state" role="status">{tr('ipp.inbox.loading')}</div>;
    }
    if (liveErr && rows.length === 0) {
      return (
        <div className="empty-state" role="status">
          <div>{tr('ipp.inbox.failed')}</div>
          <div className="hint" style={{ marginTop: 8 }}>{liveErr}</div>
          <div className="ipp-bal-actions" style={{ marginTop: 12 }}>
            <button type="button" className="toolbtn" onClick={loadInbox}>{tr('ipp.retry')}</button>
          </div>
        </div>
      );
    }
    if (rows.length === 0) {
      return (
        <div className="empty-state" role="status">
          <div>{tr('ipp.inbox.none')}</div>
          <div className="hint" style={{ marginTop: 8 }}>{tr('ipp.inbox.noneHint')}</div>
          <div className="ipp-bal-actions" style={{ marginTop: 12 }}>
            <button type="button" className="toolbtn" onClick={loadInbox}>{tr('ipp.refresh')}</button>
          </div>
        </div>
      );
    }
    const awaiting = rows.filter(r => r.providerStep === 'committed').length;
    return (
      <>
        <div className="ipp-kpis">
          <KPI label={tr('ipp.kpi.awaiting')} value={String(awaiting)} sub={tr('ipp.inbox.count', { n: rows.length })} />
        </div>
        <div className="ipp-bal-actions" style={{ marginBottom: 8 }}>
          <button type="button" className="toolbtn" onClick={loadInbox} disabled={!!busyId}>{tr('ipp.refresh')}</button>
        </div>
        <div className="stack ipp-pay-list">
          {rows.map(r => (
            <IppPaymentRow key={r.id} pay={r} tips={tips} variant="merchant"
                           onMarkDelivered={deliveredLive} />
          ))}
        </div>
      </>
    );
  }
  const delivered = (pay) => {
    update(pay.id, { providerStep:'released', chainStep:'broadcast' });
    toast(tr('ipp.mock.delivered'), 'ok');
    setTimeout(() => update(pay.id, { chainStep:'in_block' }), 1500);
    setTimeout(() => update(pay.id, { chainStep:'confirmed', txid:'b1d2c3e4f5a60718293a4b5c6d7e8f90' }), 3000);
    if (pay.mode === 'fiat') setTimeout(() => update(pay.id, { providerStep:'fiat_paid', fiatRef:'SEPA NW-88231' }), 4500);
    // Linked payer-side row (demo): Mark delivered also advances Payer → Payments.
    if (pay.mirrorId && onMirrorReleased) onMirrorReleased(pay.mirrorId, pay);
  };
  // Post-settlement refund is a new ordinary tx (not escrow unlock).
  const refundAfter = (pay) => {
    const txid = 'rfnd' + Math.floor(Math.random() * 1e12).toString(16);
    update(pay.id, { refunded: true, refundTxid: txid, refundAtoms: Math.round(pay.amount * 1e8) });
    toast(tr('ipp.mock.refund', { txid: shortHash(txid), amount: ippAmt(pay.amount, pay.isBeacon) }), 'ok');
  };
  const committed = incoming.filter(r => r.providerStep === 'committed');
  const owedFiat = committed.filter(r => r.mode === 'fiat').length;
  return (
    <>
      <div className="ipp-kpis">
        <KPI label={tr('ipp.kpi.awaiting')} value={String(committed.length)} sub={tr('ipp.kpi.awaitingSub', { n: owedFiat })} />
        <KPI label={tr('ipp.kpi.disputed')} value={String(incoming.filter(r => r.providerStep === 'disputed').length)} sub={tr('ipp.kpi.disputedSub')} />
      </div>
      <div className="stack ipp-pay-list">
        {incoming.map(r => (
          <IppPaymentRow key={r.id} pay={r} tips={tips} variant="merchant"
                         onMarkDelivered={delivered} onViewCommitment={setViewing}
                         onPostSettlementRefund={refundAfter} />
        ))}
      </div>
      {viewing && <IppCommitmentDialog pay={viewing.pay} opener={viewing.opener} toast={toast} onClose={() => setViewing(null)} />}
    </>
  );
}

function IppProvidersTab({ role = 'payer', live = false, onOpenSlot }) {
  // Live mode: never paint IPP_PROVIDERS_MOCK next to real escrows (no invented values).
  // Slot list comes from Filament GET /sam/slots (trusted epoch + Keystone registry root check).
  const [slots, setSlots] = React.useState(null);
  const [slotsErr, setSlotsErr] = React.useState('');
  const [slotsBusy, setSlotsBusy] = React.useState(false);
  const refreshSlots = React.useCallback(async () => {
    if (!live || !window.filamentSam?.slots) return;
    setSlotsBusy(true);
    const r = await window.filamentSam.slots();
    setSlotsBusy(false);
    if (r.ok) {
      setSlots(r.data || { slots: [] });
      setSlotsErr('');
    } else {
      setSlotsErr(trServer(r.error) || (r.offline ? tr('server.offline') : tr('ipp.sam.listFailed')));
      setSlots(prev => prev);
    }
  }, [live]);
  React.useEffect(() => {
    if (!live) return undefined;
    refreshSlots();
    const t = setInterval(refreshSlots, 30_000);
    return () => clearInterval(t);
  }, [live, refreshSlots]);

  if (live) {
    const rows = slots?.slots || [];
    return (
      <div className="stack">
        <div className="ipp-kpis">
          <KPI label={tr('ipp.sam.epoch')} value={slots?.epoch != null ? String(slots.epoch) : tr('common.notAvailable')}
               sub={tr('ipp.sam.epochSub')} />
          <KPI label={tr('ipp.sam.occupied')} value={slots ? String(rows.length) : tr('common.notAvailable')}
               sub={tr('ipp.sam.occupiedSub')} />
          <div className="ipp-kpi-action">
            <button type="button" className="toolbtn" disabled={slotsBusy} onClick={refreshSlots}>
              {slotsBusy ? tr('ipp.refreshing') : tr('ipp.sam.refresh')}
            </button>
            <div className="hint">
              {role === 'merchant'
                ? tr('ipp.sam.hintMerchant')
                : tr('ipp.sam.hintPayer')}
            </div>
          </div>
        </div>
        {slotsErr && (
          <div className="alert-banner bad" role="alert">
            <span aria-hidden="true"><Icon name="alert" size={14} /></span>
            <div className="body">{slotsErr}</div>
          </div>
        )}
        {!slots && !slotsErr && <div className="empty-state">{tr('ipp.sam.loading')}</div>}
        {slots && rows.length === 0 && (
          <div className="empty-state" role="status">{tr('ipp.sam.none')}</div>
        )}
        {rows.length > 0 && (
          <div className="ipp-prov-grid">
            {rows.map(s => (
              <div key={s.slot_id} className="card ipp-prov">
                <div className="ipp-bal-head">
                  <div className="ipp-identity">
                    <div className="ipp-bal-title">{tr('offer.samSlot', { n: s.slot_id })}</div>
                    <div className="hint">{tr('ipp.sam.registryEpoch', { epoch: slots.epoch })}</div>
                  </div>
                  {s.policy_refusal
                    ? <Pill kind="warn">{tr('ipp.sam.blockedPill')}</Pill>
                    : <Pill kind="ok">{tr('ipp.sam.occupiedPill')}</Pill>}
                </div>
                <dl className="ipp-terms">
                  <dt>{tr('acct.address')}</dt>
                  <dd className="mono">{shortHash(s.address_hex, 10, 8)}</dd>
                </dl>
                {s.policy_refusal && <div className="hint">{trServer(s.policy_refusal)}</div>}
                {typeof onOpenSlot === 'function' && (
                  <div className="ipp-bal-actions">
                    <button type="button" className="toolbtn primary" disabled={!!s.policy_refusal}
                            onClick={() => onOpenSlot(s.slot_id)}>{tr('ipp.sam.openWith')}</button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }
  return (
    <div className="ipp-prov-grid">
      {IPP_PROVIDERS_MOCK.map(p => (
        <div key={p.id} className={`card ipp-prov${p.verified ? '' : ' ipp-prov-unverified'}`}>
          <div className="ipp-bal-head">
            <div className="ipp-identity">
              <div className="ipp-bal-title">{p.name}</div>
              <div className="hint">{p.source === 'registry' ? tr('ipp.prov.registry', { slot: `#${p.slot}` }) : tr('ipp.prov.manual')}</div>
            </div>
            {p.verified ? <Pill kind="ok">{tr('ipp.prov.verified')}</Pill> : <Pill kind="warn">{tr('ipp.prov.notVerified')}</Pill>}
          </div>
          <dl className="ipp-terms">
            <dt>{tr('send.feeRow')}</dt><dd><span dir="ltr">{ippPct(p.feeBps)}</span></dd>
            <dt>{tr('ipp.prov.lock')}</dt><dd>{tr('ipp.blocks', { n: `${p.minLock.toLocaleString()}–${p.maxLock.toLocaleString()}` })}</dd>
            <dt>{tr('ipp.prov.margin')}</dt><dd>{tr('ipp.blocks', { n: p.margin })}</dd>
            <dt>{tr('ipp.prov.chains')}</dt><dd>{p.chains.map(c => chainLabel(c === null, c)).join(' · ')}</dd>
            <dt>{tr('ipp.prov.settlement')}</dt><dd>{p.modes.map(m => m === 'fiat' ? tr('ipp.fiatIn', { currency: p.fiat }) : tr('ipp.crypto')).join(' · ')}</dd>
            {role === 'merchant'
              ? <><dt>{tr('ipp.prov.compliance')}</dt><dd dir="auto">{p.compliance}</dd></>
              : <><dt>{tr('ipp.prov.kyc')}</dt><dd dir="auto">{p.kyc}</dd></>}
            <dt>{tr('ipp.prov.disputes')}</dt><dd><span dir="ltr">{p.dispute}</span></dd>
            <dt>{tr('ipp.endpoint')}</dt><dd className="mono">{p.endpoint}</dd>
            <dt>{tr('ipp.prov.terms')}</dt><dd className="mono">{p.termsHash ? shortHash(p.termsHash, 8, 6) : '—'}</dd>
          </dl>
          {!p.verified && <div className="ipp-warn"><span aria-hidden="true"><Icon name="alert" size={14} /></span><span>{tr('ipp.prov.warn')}</span></div>}
        </div>
      ))}
    </div>
  );
}

// ── Merchant tab ──────────────────────────────────────────────────────────────

function IppAgreementDialog({ agreement, opener, onClose, toast }) {
  const id = React.useId();
  const closeRef = React.useRef(null);
  React.useEffect(() => {
    const back = opener || document.activeElement;
    closeRef.current?.focus();
    const onKey = (e) => { if (e.key === 'Escape') { e.preventDefault(); onClose(); } };
    window.addEventListener('keydown', onKey);
    return () => { window.removeEventListener('keydown', onKey); if (back?.isConnected) back.focus(); };
  }, [onClose, opener]);
  const json = JSON.stringify(agreement, null, 2);
  return (
    <div className="ipp-overlay" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="ipp-dialog card ipp-commit" role="dialog" aria-modal="true" aria-labelledby={`${id}-h`}>
        <div className="contact-form-head ipp-dialog-head">
          <h3 id={`${id}-h`}>{tr('ipp.agr.title', { name: agreement.provider_name })} <span className="pill acc ipp-mock-pill">{tr('ipp.mock')}</span></h3>
          <button type="button" ref={closeRef} className="toolbtn ghost" onClick={onClose} aria-label={tr('common.close')}><Icon name="close" size={14} /></button>
        </div>
        <div className="hint">{trRich('ipp.agr.hint', { field: 'agreement_hash' })}</div>
        <dl className="ipp-terms">
          <dt>{tr('hw.version')}</dt><dd className="mono">{agreement.version}</dd>
          <dt>{tr('ipp.agr.signed')}</dt><dd>{agreement.signed_at}</dd>
          <dt>{tr('ipp.agr.law')}</dt><dd>{agreement.governing_law}</dd>
          <dt>{tr('ipp.prov.settlement')}</dt><dd>{agreement.fiat_currency ? tr('ipp.fiatIn', { currency: agreement.fiat_currency }) : tr('ipp.crypto')}</dd>
          <dt>{tr('ipp.prov.disputes')}</dt><dd><span dir="ltr">{agreement.dispute}</span></dd>
          <dt>{tr('ipp.prov.compliance')}</dt><dd dir="auto">{agreement.compliance}</dd>
          <dt>{tr('ipp.termsHash')}</dt><dd className="mono">{shortHash(agreement.terms_hash, 8, 6)}</dd>
          <dt>{tr('ipp.agr.liability')}</dt><dd dir="auto">{agreement.liability}</dd>
        </dl>
        <div className="cnt-form-actions ipp-form-actions">
          <button type="button" className="toolbtn" onClick={() => { copyText(json); toast(tr('ipp.agr.copied'), 'ok'); }}>{tr('ipp.copyJson')}</button>
          <button type="button" className="btn-primary" onClick={onClose}>{tr('common.close')}</button>
        </div>
      </div>
    </div>
  );
}

function IppLiveAgreementsTab({ toast }) {
  const account = usePaymentAccount();
  const [rows, setRows] = React.useState(null);
  const [err, setErr] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [form, setForm] = React.useState({
    provider_pk_hex: '', provider_url: '', label: '', settlement: 'crypto',
    terms_hash_hex: '', accept: true, notes: '',
  });
  const id = React.useId();
  const load = React.useCallback(async () => {
    const r = await window.filamentIpp.agreementsList();
    if (!r.ok) { setErr(trServer(r.error) || tr('ipp.agr.unavailable')); setRows([]); return; }
    setErr('');
    setRows(r.data || []);
  }, [account]);
  React.useEffect(() => { load(); }, [load]);
  const save = async () => {
    setBusy(true);
    const body = {
      provider_pk_hex: form.provider_pk_hex.trim().replace(/^0x/, ''),
      provider_url: form.provider_url.trim() || null,
      label: form.label.trim(),
      settlement: form.settlement,
      terms_hash_hex: form.terms_hash_hex.trim() || null,
      accept: !!form.accept,
      notes: form.notes.trim(),
    };
    const r = await window.filamentIpp.agreementsPut(body);
    setBusy(false);
    if (!r.ok) { toast(tr('ipp.agr.saveFailed', { error: trServer(r.error) }), 'err'); return; }
    toast(tr('ipp.agr.saved'), 'ok');
    setForm({ provider_pk_hex: '', provider_url: '', label: '', settlement: 'crypto', terms_hash_hex: '', accept: true, notes: '' });
    await load();
  };
  const [removing, setRemoving] = React.useState(null);
  const remove = async (row) => {
    setRemoving(null);
    setBusy(true);
    const r = await window.filamentIpp.agreementsDelete(row.id);
    setBusy(false);
    if (!r.ok) { toast(tr('ipp.agr.removeFailed', { error: trServer(r.error) }), 'err'); return; }
    toast(tr('ipp.agr.removed'), 'ok');
    await load();
  };
  const toggleAccept = async (row) => {
    setBusy(true);
    const r = await window.filamentIpp.agreementsPut({
      id: row.id,
      provider_pk_hex: row.provider_pk_hex,
      provider_url: row.provider_url,
      provider_slot_id: row.provider_slot_id,
      label: row.label,
      accept: !row.accept,
      settlement: row.settlement,
      terms_hash_hex: row.terms_hash_hex,
      notes: row.notes,
    });
    setBusy(false);
    if (!r.ok) { toast(tr('ipp.agr.updateFailed', { error: trServer(r.error) }), 'err'); return; }
    toast(tr(row.accept ? 'ipp.agr.nowRefused' : 'ipp.agr.nowAccepted', { name: row.label || shortHash(row.provider_pk_hex) }), 'ok');
    await load();
  };
  if (rows === null) return <div className="empty-state" role="status">{tr('ipp.agr.loading')}</div>;
  const pkOk = /^(0x)?[0-9a-fA-F]{64}$/.test(form.provider_pk_hex.trim());
  const pkBad = form.provider_pk_hex.trim() !== '' && !pkOk;
  return (
    <div className="stack ipp-merchant-stack" aria-busy={busy}>
      <Card title={tr('ipp.agr.from')} sub={tr('ipp.agr.fromSub')}>
        {err && <div className="hint" role="status" dir="auto">{err}</div>}
        {rows.length === 0 ? (
          <div className="empty-state" role="status">{tr('ipp.agr.none')}</div>
        ) : (
          <div className="ipp-table-scroll" role="region" aria-label={tr('ipp.agr.table')} tabIndex={0}>
            <table className="tbl">
              <thead>
                <tr>
                  <th scope="col">{tr('offer.provider')}</th>
                  <th scope="col">{tr('ipp.agr.accept')}</th>
                  <th scope="col">{tr('ipp.prov.settlement')}</th>
                  <th scope="col">{tr('ipp.termsHash')}</th>
                  <th scope="col">{tr('inv.col.actions')}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map(row => (
                  <tr key={row.id}>
                    <td>
                      <div><span dir="auto">{row.label || shortHash(row.provider_pk_hex)}</span></div>
                      <div className="hint mono">{shortHash(row.provider_pk_hex, 10, 8)}</div>
                      {row.provider_url && <div className="hint mono">{row.provider_url}</div>}
                    </td>
                    <td>
                      <input type="checkbox" checked={!!row.accept} disabled={busy}
                             aria-label={tr('ipp.agr.acceptVia', { name: row.label || row.provider_pk_hex })}
                             onChange={() => toggleAccept(row)} />
                    </td>
                    <td>{row.settlement === 'fiat' ? tr('ipp.fiat') : tr('ipp.crypto')}</td>
                    <td className="mono">{row.terms_hash_hex ? shortHash(row.terms_hash_hex) : '—'}</td>
                    <td>
                      {removing === row.id ? (
                        <span role="group" aria-label={tr('ipp.agr.confirmRemove', { name: row.label || row.provider_pk_hex })}>
                          <button type="button" className="toolbtn danger" disabled={busy} onClick={() => remove(row)}>{tr('ipp.agr.removeNow')}</button>
                          <button type="button" className="toolbtn ghost" disabled={busy} onClick={() => setRemoving(null)} autoFocus>{tr('ipp.agr.keep')}</button>
                        </span>
                      ) : (
                        <button type="button" className="toolbtn ghost" disabled={busy}
                                aria-label={tr('ipp.agr.removeFor', { name: row.label || row.provider_pk_hex })}
                                onClick={() => setRemoving(row.id)}>{tr('ipp.agr.remove')}</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="hint ipp-merchant-note" style={{ marginTop: 12 }}>{tr('ipp.agr.keyWhy')}</div>
      </Card>
      <Card title={tr('ipp.agr.edit')} sub={tr('ipp.agr.editSub')}>
        <div className="ipp-form">
          <div className="field">
            <label htmlFor={`${id}-pk`}>{tr('ipp.agr.key')}</label>
            <input id={`${id}-pk`} className="mono" value={form.provider_pk_hex}
                   aria-invalid={pkBad} aria-describedby={`${id}-pk-hint`}
                   onChange={e => setForm(f => ({ ...f, provider_pk_hex: e.target.value }))} />
            <div id={`${id}-pk-hint`} className="hint" role={pkBad ? 'alert' : undefined}>
              {pkBad ? tr('ipp.agr.keyBad') : tr('ipp.agr.keyHint')}
            </div>
          </div>
          <div className="field">
            <label htmlFor={`${id}-url`}>{tr('ipp.agr.endpoint')}</label>
            <input id={`${id}-url`} className="mono" value={form.provider_url}
                   onChange={e => setForm(f => ({ ...f, provider_url: e.target.value }))}
                   placeholder="https://…" />
          </div>
          <div className="field">
            <label htmlFor={`${id}-label`}>{tr('ipp.agr.label')}</label>
            <input id={`${id}-label`} dir="auto" value={form.label}
                   onChange={e => setForm(f => ({ ...f, label: e.target.value }))} />
          </div>
          <div className="field">
            <label htmlFor={`${id}-mode`}>{tr('ipp.prov.settlement')}</label>
            <select id={`${id}-mode`} value={form.settlement}
                    onChange={e => setForm(f => ({ ...f, settlement: e.target.value }))}>
              <option value="crypto">{tr('ipp.crypto')}</option>
              <option value="fiat">{tr('ipp.fiat')}</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor={`${id}-terms`}>{tr('ipp.agr.termsHash')}</label>
            <input id={`${id}-terms`} className="mono" value={form.terms_hash_hex}
                   onChange={e => setForm(f => ({ ...f, terms_hash_hex: e.target.value }))} />
          </div>
          <div className="field">
            <label htmlFor={`${id}-notes`}>{tr('ipp.agr.notes')}</label>
            <input id={`${id}-notes`} dir="auto" value={form.notes}
                   onChange={e => setForm(f => ({ ...f, notes: e.target.value }))} />
          </div>
          <label className="hint ipp-check">
            <input type="checkbox" checked={form.accept}
                   onChange={e => setForm(f => ({ ...f, accept: e.target.checked }))} /> {tr('ipp.agr.acceptThis')}
          </label>
          <div className="ipp-bal-actions">
            <button type="button" className="toolbtn primary" disabled={busy || !pkOk} onClick={save}>
              {busy ? tr('ipp.agr.saving') : tr('ipp.agr.save')}
            </button>
            <button type="button" className="toolbtn" disabled={busy} onClick={load}>{tr('ipp.refresh')}</button>
          </div>
        </div>
      </Card>
    </div>
  );
}

function IppMerchantTab({ toast, live }) {
  const [rows, setRows] = React.useState(IPP_MERCHANT_MOCK);
  const [categoryId, setCategoryId] = React.useState(IPP_CATEGORIES_MOCK[1].id);
  const [reqAmount, setReqAmount] = React.useState(12.5);
  const [memo, setMemo] = React.useState(() => tr('ipp.pay.order', { id: '#A-…' }));
  const [viewing, setViewing] = React.useState(null);
  const set = (id, patch) => setRows(rs => rs.map(r => r.provider === id ? { ...r, ...patch } : r));
  const accepted = rows.filter(r => r.accept);
  const cat = IPP_CATEGORIES_MOCK.find(c => c.id === categoryId) || IPP_CATEGORIES_MOCK[0];
  const id = React.useId();

  if (live) {
    return <IppLiveAgreementsTab toast={toast} />;
  }

  const paymentRequest = {
    version: 1,
    type: 'shisha/ipp/payment_request/v1',
    merchant_id: 'merchant-5521 (you)',
    amount_atoms: Math.round(Number(reqAmount) * 1e8),
    category: cat.label,
    category_id: cat.id,
    window_blocks: cat.windowBlocks,
    memo: memo || undefined,
    providers: accepted.map(r => {
      const p = ippProvider(r.provider);
      return { id: p.id, name: p.name, settlement: r.mode, fee_bps: p.feeBps, endpoint: p.endpoint };
    }),
  };
  const requestJson = JSON.stringify(paymentRequest, null, 2);
  const requestUri = `hcrn:pay?ipp=1&amount=${paymentRequest.amount_atoms}&cat=${cat.id}&w=${cat.windowBlocks}&prov=${accepted.map(r => r.provider).join(',')}`;

  return (
    <div className="stack ipp-merchant-stack">
      <Card title={tr('ipp.agr.from')} sub={tr('ipp.agr.mockSub')}>
        <div className="ipp-table-scroll" role="region" aria-label={tr('ipp.agr.mockTable')} tabIndex={0}>
        <table className="tbl">
          <thead><tr><th scope="col">{tr('offer.provider')}</th><th scope="col">{tr('ipp.agr.accept')}</th><th scope="col">{tr('ipp.prov.settlement')}</th><th scope="col">{tr('ipp.agr.col')}</th></tr></thead>
          <tbody>
            {rows.map(r => {
              const p = ippProvider(r.provider);
              const ag = ippAgreement(r.provider, r.mode);
              return (
                <tr key={r.provider}>
                  <td>{p.name}</td>
                  <td><input type="checkbox" checked={r.accept} aria-label={tr('ipp.agr.acceptVia', { name: p.name })}
                             onChange={e => set(r.provider, { accept: e.target.checked })} /></td>
                  <td>
                    <select className="text-input ipp-select" value={r.mode} aria-label={tr('ipp.agr.settlementFor', { name: p.name })}
                            onChange={e => set(r.provider, { mode: e.target.value })}>
                      {p.modes.map(m => <option key={m} value={m}>{m === 'fiat' ? tr('ipp.fiatIn', { currency: p.fiat }) : tr('ipp.crypto')}</option>)}
                    </select>
                  </td>
                  <td>
                    {ag
                      ? <button type="button" className="toolbtn ghost"
                                onClick={e => setViewing({ agreement: ag, opener: e.currentTarget })}>{tr('ipp.view')}</button>
                      : <span className="dim">{tr('ipp.none')}</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
        <div className="hint ipp-merchant-note">{tr('ipp.agr.fiatNote')}</div>
        <div className="ipp-bal-actions">
          <button type="button" className="toolbtn" onClick={() => toast(tr('ipp.mock.settingsSaved'), 'ok')}>{tr('ipp.save')}</button>
        </div>
      </Card>

      <Card title={tr('ipp.req.title')} sub={tr('ipp.req.sub')}>
        <div className="ipp-form">
          <div className="field">
            <label htmlFor={`${id}-cat`}>{tr('ipp.req.category')}</label>
            <select id={`${id}-cat`} value={categoryId} onChange={e => setCategoryId(e.target.value)}>
              {IPP_CATEGORIES_MOCK.map(c => (
                <option key={c.id} value={c.id}>{tr('ipp.req.categoryOption', { category: ippCategoryText(c.label), n: c.windowBlocks.toLocaleString() })}</option>
              ))}
            </select>
            <div className="hint">{tr('ipp.req.window', { n: cat.windowBlocks.toLocaleString(), time: ippBlocksToText(cat.windowBlocks, false) })}</div>
          </div>
          <div className="field">
            <label htmlFor={`${id}-amt`}>{tr('term.setup.amount')}</label>
            <input id={`${id}-amt`} type="number" min={0} step="any" value={reqAmount}
                   onChange={e => setReqAmount(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor={`${id}-memo`}>{tr('ipp.req.memo')}</label>
            <input id={`${id}-memo`} type="text" dir="auto" value={memo} onChange={e => setMemo(e.target.value)} />
          </div>
          <div className="hint">
            {tr('ipp.req.providers')}{' '}
            {accepted.length
              ? accepted.map(r => `${ippProvider(r.provider).name} (${tr(r.mode === 'fiat' ? 'ipp.fiat' : 'ipp.crypto')})`).join(' · ')
              : <span className="ipp-err">{tr('ipp.req.noneAccepted')}</span>}
          </div>
          <div className="ipp-req-preview" aria-label={tr('ipp.req.preview')}>
            <div className="k-label">{tr('ipp.req.uri')}</div>
            <div className="mono ipp-commit-sig">{requestUri}</div>
          </div>
          <div className="cnt-form-actions ipp-form-actions">
            <button type="button" className="btn-primary" disabled={!accepted.length || !(Number(reqAmount) > 0)}
                    onClick={() => { copyText(requestJson); toast(tr('ipp.req.jsonCopied'), 'ok'); }}>{tr('ipp.req.copyJson')}</button>
            <button type="button" className="toolbtn" disabled={!accepted.length}
                    onClick={() => { copyText(requestUri); toast(tr('ipp.req.uriCopied'), 'ok'); }}>{tr('ipp.req.copyUri')}</button>
          </div>
        </div>
      </Card>

      {viewing && <IppAgreementDialog agreement={viewing.agreement} opener={viewing.opener} toast={toast}
                                       onClose={() => setViewing(null)} />}
    </div>
  );
}

// ── Open a balance (dialog) ───────────────────────────────────────────────────

// Escrow model (D14): no refund round. The policy (sender + provider keys, H) is known before
// funding, the funding pays its hash P, and the balance is usable once the funding is in a block.
const OPEN_STEPS = ['policy', 'funding', 'in_block', 'backed_up'];

function IppOpenDialog({ onClose, onOpened, toast, returnFocusRef, tips }) {
  const registry = IPP_PROVIDERS_MOCK.filter(p => p.verified);
  const [providerId, setProviderId] = React.useState(registry[0].id);
  const p = ippProvider(providerId);
  const [chain, setChain] = React.useState(String(p.chains[0]));
  const [amount, setAmount] = React.useState(200);
  const [lock, setLock] = React.useState(p.minLock * 2);
  const [slots, setSlots] = React.useState(4);
  const [phase, setPhase] = React.useState('form');   // form | review | progress
  const [prog, setProg] = React.useState(-1);
  const id = React.useId();
  const firstRef = React.useRef(null);
  const dialogRef = React.useRef(null);

  // Accessibility only: phase/progress logic and simulation timers unchanged.
  React.useEffect(() => {
    (firstRef.current || dialogRef.current)?.focus();
  }, [phase, prog]);
  React.useEffect(() => {
    const opener = returnFocusRef?.current || document.activeElement;
    return () => { if (opener?.isConnected && typeof opener.focus === 'function') opener.focus(); };
  }, [returnFocusRef]);
  React.useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape' && phase !== 'progress') { e.preventDefault(); onClose(); }
      if (e.key !== 'Tab') return;
      const dialog = dialogRef.current;
      if (!dialog) return;
      const focusable = Array.from(dialog.querySelectorAll(
        'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )).filter(el => el.getClientRects().length > 0 && !el.closest('[hidden]'));
      const first = focusable[0], last = focusable[focusable.length - 1];
      if (!first || !last) { e.preventDefault(); dialog.focus(); return; }
      if (e.shiftKey && (document.activeElement === first || !focusable.includes(document.activeElement))) {
        e.preventDefault(); last.focus();
      } else if (!e.shiftKey && (document.activeElement === last || !focusable.includes(document.activeElement))) {
        e.preventDefault(); first.focus();
      }
    };
    const onFocus = (e) => {
      if (dialogRef.current && !dialogRef.current.contains(e.target)) (firstRef.current || dialogRef.current).focus();
    };
    window.addEventListener('keydown', onKey);
    document.addEventListener('focusin', onFocus);
    return () => { window.removeEventListener('keydown', onKey); document.removeEventListener('focusin', onFocus); };
  }, [phase, onClose]);
  React.useEffect(() => {        // keep chain and lock valid when provider changes
    setChain(String(p.chains[0]));
    setLock(l => Math.min(Math.max(l, p.minLock), p.maxLock));
  }, [providerId]);

  const isBeacon = chain === 'null';
  const shardId = isBeacon ? null : Number(chain);
  const tip = ippMockTip(tips, isBeacon, shardId);
  const unlockH = tip + Number(lock);
  const fee = amount * p.feeBps / 10_000;
  const lockOk = lock >= p.minLock && lock <= p.maxLock;
  const valid = amount > 0 && lockOk && slots >= 1 && slots <= 16;

  const start = () => {
    setPhase('progress');
    OPEN_STEPS.slice(0, 3).forEach((_, i) => setTimeout(() => setProg(i), 700 * (i + 1)));
  };
  const backup = () => {
    setProg(3);
    const per = Math.round((amount / slots) * 100) / 100;
    onOpened({ id:'b' + Date.now(), provider:providerId, isBeacon, shardId, unlockH, policyBackedUp:true,
      slots: Array.from({ length: slots }, (_, i) => ({ id:`n${Date.now()}-${i}`, amount: per, state:'available' })) });
    toast(tr('ipp.mock.opened'), 'ok');
  };

  return (
    <div className="ipp-overlay" onMouseDown={e => { if (e.target === e.currentTarget && phase !== 'progress') onClose(); }}>
      <div className="ipp-dialog card" ref={dialogRef} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={`${id}-h`}>
        <div className="contact-form-head ipp-dialog-head">
          <h3 id={`${id}-h`}>{tr('ipp.open.title')} <span className="pill acc ipp-mock-pill">{tr('ipp.mock')}</span></h3>
          {phase !== 'progress' && <button type="button" className="toolbtn ghost" onClick={onClose} aria-label={tr('common.close')}><Icon name="close" size={14} /></button>}
        </div>

        {phase === 'form' && (
          <div className="ipp-form">
            <div className="field">
              <label htmlFor={`${id}-prov`}>{tr('offer.provider')}</label>
              <select id={`${id}-prov`} ref={firstRef} value={providerId} onChange={e => setProviderId(e.target.value)}>
                {registry.map(r => <option key={r.id} value={r.id}>{tr('ipp.open.providerOption', { name: r.name, percent: ippPct(r.feeBps) })}</option>)}
              </select>
            </div>
            <div className="field">
              <label htmlFor={`${id}-chain`}>{tr('ipp.chain')}</label>
              <select id={`${id}-chain`} value={chain} aria-describedby={`${id}-chain-hint`} onChange={e => setChain(e.target.value)}>
                {p.chains.map(c => <option key={String(c)} value={String(c)}>{chainLabel(c === null, c)}</option>)}
              </select>
              <div id={`${id}-chain-hint`} className="hint">{tr('ipp.open.chainHint')}</div>
            </div>
            <div className="field">
              <label htmlFor={`${id}-amt`}>{tr('ipp.amountIn', { unit: ippUnit(isBeacon) })}</label>
              <input id={`${id}-amt`} type="number" min={0} step="any" value={amount}
                     onChange={e => setAmount(Number(e.target.value))} />
            </div>
            <div className="field">
              <label htmlFor={`${id}-lock`}>{tr('ipp.open.lock')}</label>
              <input id={`${id}-lock`} type="number" min={p.minLock} max={p.maxLock} value={lock}
                     aria-describedby={`${id}-lock-hint`} aria-invalid={!lockOk} onChange={e => setLock(Number(e.target.value))} />
              <div id={`${id}-lock-hint`} className={`hint${lockOk ? '' : ' ipp-err'}`}>
                {tr('ipp.open.lockHint', { name: p.name, range: `${p.minLock.toLocaleString()}–${p.maxLock.toLocaleString()}`,
                  height: `#${fmtHeight(unlockH)}`, time: ippBlocksToText(lock, isBeacon) })}
              </div>
            </div>
            <div className="field">
              <label htmlFor={`${id}-slots`}>{tr('ipp.open.slots')}</label>
              <input id={`${id}-slots`} type="number" min={1} max={16} value={slots}
                     aria-describedby={`${id}-slots-hint`} onChange={e => setSlots(Number(e.target.value))} />
              <div id={`${id}-slots-hint`} className="hint">{tr('ipp.open.slotsHint', { n: slots })}</div>
            </div>
            <div className="cnt-form-actions ipp-form-actions">
              <button type="button" className="btn-primary" disabled={!valid} onClick={() => setPhase('review')}>{tr('ipp.open.review')}</button>
              <button type="button" className="toolbtn" onClick={onClose}>{tr('common.cancel')}</button>
            </div>
          </div>
        )}

        {phase === 'review' && (
          <div className="ipp-form">
            <div className="summary-list">
              <div className="summary-row"><span className="k">{tr('offer.provider')}</span><span className="v">{p.name}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.chain')}</span><span className="v">{ippChainName(isBeacon, shardId)}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.amount')}</span><span className="v">{tr('ipp.open.inSlots', { amount: ippAmt(amount, isBeacon), n: slots })}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.open.feePer')}</span><span className="v">{tr('ipp.open.feeAll', { percent: ippPct(p.feeBps), fee: ippAmt(fee, isBeacon) })}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.unlock')}</span><span className="v">#{fmtHeight(unlockH)} · {ippBlocksToText(lock, isBeacon)}</span></div>
            </div>
            <div className="ipp-info">
              <span aria-hidden="true"><Icon name="shield" size={14} /></span>
              <span>{tr('ipp.open.unlockInfo')}</span>
            </div>
            <div className="cnt-form-actions ipp-form-actions">
              <button type="button" ref={firstRef} className="btn-primary" onClick={start}>{tr('ipp.open.fund')}</button>
              <button type="button" className="toolbtn" onClick={() => setPhase('form')}>{tr('ipp.back')}</button>
            </div>
          </div>
        )}

        {phase === 'progress' && (
          <div className="ipp-form">
            <div role="status" aria-live="polite" aria-atomic="true">
              <ol className="ipp-steps ipp-steps-v" aria-label={tr('ipp.open.title')}>
                {OPEN_STEPS.map((s, i) => (
                  <li key={s} className={`${i <= prog ? 'done' : ''}${i === prog ? ' current' : ''}`} aria-current={i === prog ? 'step' : undefined}>
                    <span className="ipp-step-dot" aria-hidden="true">{i <= prog && <Icon name={i === prog ? 'chevron' : 'check'} size={10} />}</span>
                    <span>{tr(`ipp.open.step.${s}`)}</span>
                  </li>
                ))}
              </ol>
              {prog < 2 && <div className="hint ipp-progress-hint">{tr('ipp.simulating')}</div>}
            </div>
            {prog === 2 && (
              <div className="cnt-form-actions ipp-form-actions">
                <button type="button" ref={firstRef} className="btn-primary" onClick={backup}>{tr('ipp.open.finish')}</button>
              </div>
            )}
            {prog === 3 && (
              <div className="cnt-form-actions ipp-form-actions">
                <button type="button" ref={firstRef} className="btn-primary" onClick={onClose}>{tr('ipp.done')}</button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ── Top up an existing balance (dialog) ───────────────────────────────────────
// Same policy → fund → block → backup order as open. Provider, chain and unlock H stay fixed.

function IppTopUpDialog({ bal, tips, onClose, onToppedUp, toast, returnFocusRef }) {
  const p = ippProvider(bal.provider);
  const tip = ippMockTip(tips, bal.isBeacon, bal.shardId);
  const left = bal.unlockH - tip;
  const [amount, setAmount] = React.useState(80);
  const [slots, setSlots] = React.useState(2);
  const [phase, setPhase] = React.useState('form');
  const [prog, setProg] = React.useState(-1);
  const id = React.useId();
  const firstRef = React.useRef(null);
  const dialogRef = React.useRef(null);

  React.useEffect(() => { (firstRef.current || dialogRef.current)?.focus(); }, [phase, prog]);
  React.useEffect(() => {
    const opener = returnFocusRef?.current || document.activeElement;
    return () => { if (opener?.isConnected && typeof opener.focus === 'function') opener.focus(); };
  }, [returnFocusRef]);
  React.useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape' && phase !== 'progress') { e.preventDefault(); onClose(); }
      if (e.key !== 'Tab') return;
      const dialog = dialogRef.current;
      if (!dialog) return;
      const focusable = Array.from(dialog.querySelectorAll(
        'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
      )).filter(el => el.getClientRects().length > 0 && !el.closest('[hidden]'));
      const first = focusable[0], last = focusable[focusable.length - 1];
      if (!first || !last) { e.preventDefault(); dialog.focus(); return; }
      if (e.shiftKey && (document.activeElement === first || !focusable.includes(document.activeElement))) {
        e.preventDefault(); last.focus();
      } else if (!e.shiftKey && (document.activeElement === last || !focusable.includes(document.activeElement))) {
        e.preventDefault(); first.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [phase, onClose]);

  const valid = amount > 0 && slots >= 1 && slots <= 16 && left > (p?.margin || 0);

  const start = () => {
    setPhase('progress');
    OPEN_STEPS.slice(0, 3).forEach((_, i) => setTimeout(() => setProg(i), 700 * (i + 1)));
  };
  const finish = () => {
    setProg(3);
    const per = Math.round((amount / slots) * 100) / 100;
    const newSlots = Array.from({ length: slots }, (_, i) => ({
      id: `tu${Date.now()}-${i}`, amount: per, state: 'available',
    }));
    onToppedUp(bal.id, newSlots);
    toast(tr('ipp.mock.toppedUp', { amount: ippAmt(amount, bal.isBeacon), n: slots }), 'ok');
  };

  return (
    <div className="ipp-overlay" onMouseDown={e => { if (e.target === e.currentTarget && phase !== 'progress') onClose(); }}>
      <div className="ipp-dialog card" ref={dialogRef} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={`${id}-h`}>
        <div className="contact-form-head ipp-dialog-head">
          <h3 id={`${id}-h`}>{tr('ipp.topup.title')} <span className="pill acc ipp-mock-pill">{tr('ipp.mock')}</span></h3>
          {phase !== 'progress' && <button type="button" className="toolbtn ghost" onClick={onClose} aria-label={tr('common.close')}><Icon name="close" size={14} /></button>}
        </div>
        {phase === 'form' && (
          <div className="ipp-form">
            <div className="summary-list">
              <div className="summary-row"><span className="k">{tr('offer.provider')}</span><span className="v">{p.name}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.chain')}</span><span className="v">{ippChainName(bal.isBeacon, bal.shardId)}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.unlock')}</span><span className="v">#{fmtHeight(bal.unlockH)} · {tr('ipp.left', { time: ippBlocksToText(left, bal.isBeacon) })}</span></div>
            </div>
            <div className="field">
              <label htmlFor={`${id}-amt`}>{tr('ipp.topup.amount', { unit: ippUnit(bal.isBeacon) })}</label>
              <input id={`${id}-amt`} ref={firstRef} type="number" min={0} step="any" value={amount}
                     onChange={e => setAmount(Number(e.target.value))} />
            </div>
            <div className="field">
              <label htmlFor={`${id}-slots`}>{tr('ipp.topup.newSlots')}</label>
              <input id={`${id}-slots`} type="number" min={1} max={16} value={slots}
                     aria-describedby={`${id}-slots-hint`} onChange={e => setSlots(Number(e.target.value))} />
              <div id={`${id}-slots-hint`} className="hint">{tr('ipp.topup.slotsHint', { n: slots, amount: ippAmt(amount / Math.max(1, slots), bal.isBeacon) })}</div>
            </div>
            <div className="ipp-info">
              <span aria-hidden="true"><Icon name="shield" size={14} /></span>
              <span>{tr('ipp.topup.samePolicy')}</span>
            </div>
            <div className="cnt-form-actions ipp-form-actions">
              <button type="button" className="btn-primary" disabled={!valid} onClick={() => setPhase('review')}>{tr('ipp.open.review')}</button>
              <button type="button" className="toolbtn" onClick={onClose}>{tr('common.cancel')}</button>
            </div>
          </div>
        )}
        {phase === 'review' && (
          <div className="ipp-form">
            <div className="summary-list">
              <div className="summary-row"><span className="k">{tr('ipp.topup.add')}</span><span className="v">{tr('ipp.open.inSlots', { amount: ippAmt(amount, bal.isBeacon), n: slots })}</span></div>
              <div className="summary-row"><span className="k">{tr('ipp.topup.same')}</span><span className="v">#{fmtHeight(bal.unlockH)}</span></div>
            </div>
            <div className="cnt-form-actions ipp-form-actions">
              <button type="button" ref={firstRef} className="btn-primary" onClick={start}>{tr('ipp.topup.fund')}</button>
              <button type="button" className="toolbtn" onClick={() => setPhase('form')}>{tr('ipp.back')}</button>
            </div>
          </div>
        )}
        {phase === 'progress' && (
          <div className="ipp-form">
            <div role="status" aria-live="polite" aria-atomic="true">
              <ol className="ipp-steps ipp-steps-v" aria-label={tr('ipp.topup.label')}>
                {OPEN_STEPS.map((s, i) => (
                  <li key={s} className={`${i <= prog ? 'done' : ''}${i === prog ? ' current' : ''}`} aria-current={i === prog ? 'step' : undefined}>
                    <span className="ipp-step-dot" aria-hidden="true">{i <= prog && <Icon name={i === prog ? 'chevron' : 'check'} size={10} />}</span>
                    <span>{tr(`ipp.open.step.${s}`)}</span>
                  </li>
                ))}
              </ol>
              {prog < 2 && <div className="hint ipp-progress-hint">{tr('ipp.simulating')}</div>}
            </div>
            {prog === 2 && (
              <div className="cnt-form-actions ipp-form-actions">
                <button type="button" ref={firstRef} className="btn-primary" onClick={finish}>{tr('ipp.topup.finish')}</button>
              </div>
            )}
            {prog === 3 && (
              <div className="cnt-form-actions ipp-form-actions">
                <button type="button" ref={firstRef} className="btn-primary" onClick={onClose}>{tr('ipp.done')}</button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ── View ──────────────────────────────────────────────────────────────────────

function ViewProviders({ state, toast }) {
  const tips = React.useMemo(() => ippTipsFromState(state), [state]);
  const [role, setRoleState] = React.useState(() => {
    try { return localStorage.getItem('filament_ipp_role') === 'merchant' ? 'merchant' : 'payer'; } catch { return 'payer'; }
  });
  const [tab, setTab] = React.useState(role === 'merchant' ? 'incoming' : 'balances');
  const setRole = (r) => {
    setRoleState(r);
    setTab(r === 'merchant' ? 'incoming' : 'balances');
    try { localStorage.setItem('filament_ipp_role', r); } catch {}
  };
  // Prepaid/escrow list: mock only offline; live backend never falls back to Northwind samples.
  const prepaid = useIppPrepaidBalances(state);
  const [mockBalances, setBalances] = React.useState(() => IPP_BALANCES_MOCK.map(r => ippAbs(r, IPP_TIPS_DEFAULT)));
  const live = prepaid.mode === 'live';
  const liveError = prepaid.error || '';
  const refreshLive = prepaid.refresh;
  const balances = live ? prepaid.balances : mockBalances;
  const [payments, setPayments] = React.useState(() => IPP_PAYMENTS_MOCK.map(r => ippAbs(r, IPP_TIPS_DEFAULT)));
  const [incoming, setIncoming] = React.useState(() => IPP_INCOMING_MOCK.map(r => ippAbs(r, IPP_TIPS_DEFAULT)));
  const livePayments = React.useMemo(
    () => (live ? ippLivePaymentsFromBalances(balances) : null),
    [live, balances],
  );
  const displayPayments = live ? livePayments : payments;
  const [opening, setOpening] = React.useState(false);
  const [openSlotPrefill, setOpenSlotPrefill] = React.useState(null);
  const [topUpBal, setTopUpBal] = React.useState(null);
  const pendingCount = displayPayments.filter(p => p.providerStep === 'committed' || p.heldState === 'unanswered').length;
  const id = React.useId();
  const tabRefs = React.useRef({});
  const openRef = React.useRef(null);
  const topUpRef = React.useRef(null);

  // A released payment returns its change to the same policy hash: a new escrow output that is
  // usable once the payment is in a block (positional inputs). No provider refund is needed.
  const setSlot = (payId, fn) => setBalances(bs => bs.map(b => ({ ...b,
    slots: b.slots.map(sl => sl.payment === payId ? fn(sl) : sl).filter(sl => sl.amount > 0) })));
  const released = (pay) => {
    setSlot(pay.id, sl => ({ ...sl, amount: Math.round((sl.amount - pay.amount - pay.fee) * 1e4) / 1e4, state:'confirming' }));
    setTimeout(() => setSlot(pay.id, sl => ({ ...sl, state:'available', payment: undefined })), 6000);
  };
  // Merchant Mark delivered with mirrorId also advances the linked payer payment (shared mock state).
  const mirrorReleased = (mirrorId, fromIncoming) => {
    const patch = { providerStep: 'released', chainStep: 'broadcast' };
    setPayments(ps => ps.map(x => x.id === mirrorId ? { ...x, ...patch } : x));
    toast(tr('ipp.mock.linked'), 'ok');
    const mirror = { id: mirrorId, amount: fromIncoming.amount, fee: fromIncoming.fee };
    setTimeout(() => released(mirror), 1500);
    setTimeout(() => setPayments(ps => ps.map(x => x.id === mirrorId ? { ...x, chainStep: 'in_block' } : x)), 1500);
    setTimeout(() => setPayments(ps => ps.map(x => x.id === mirrorId
      ? { ...x, chainStep: 'confirmed', txid: 'a7c3e19b04d2f65810ee3b7c9a0d5f21' } : x)), 3500);
  };

  // Payer and merchant need different tools; the provider terms show KYC to the payer and
  // compliance to the merchant.
  const TABS = role === 'merchant' ? [
    ['incoming', tr('ipp.tab.incoming')],
    ['providers', tr('app.nav.providers')],
    ['settings', tr('ipp.tab.accept')],
  ] : [
    ['balances', tr('ipp.tab.balances')],
    ['payments', pendingCount ? tr('ipp.tab.paymentsHeld', { n: pendingCount }) : tr('ipp.tab.payments')],
    ['providers', tr('app.nav.providers')],
  ];

  const onTabKeyDown = (e, k) => {
    const index = TABS.findIndex(([key]) => key === k);
    let next;
    const [forward, back] = i18nDir() === 'rtl' ? ['ArrowLeft', 'ArrowRight'] : ['ArrowRight', 'ArrowLeft'];
    if (e.key === forward) next = (index + 1) % TABS.length;
    else if (e.key === back) next = (index - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = TABS.length - 1;
    else return;
    e.preventDefault();
    const key = TABS[next][0];
    setTab(key);
    tabRefs.current[key]?.focus();
  };

  return (
    <div className="ipp-view">
      {live ? <IppLiveBanner error={liveError} /> : <IppPreviewBanner />}
      {live && typeof IppSamPolicyBanner === 'function' && <IppSamPolicyBanner toast={toast} />}
      {live && <IppHotKeyBar toast={toast} onChange={refreshLive} />}
      {live && role === 'merchant' && <IppMerchantDelivery toast={toast} />}
      <div className="ipp-role" role="group" aria-label={tr('ipp.viewAs')}>
        <span className="k-label">{tr('ipp.viewAs')}</span>
        {[['payer', tr('ipp.payer')], ['merchant', tr('term.merchant')]].map(([r, label]) => (
          <button type="button" key={r} className={`toolbtn${role === r ? ' primary' : ''}`} aria-pressed={role === r} onClick={() => setRole(r)}>{label}</button>
        ))}
        <span className="hint">{role === 'merchant' ? tr('ipp.viewAs.merchantHint') : tr('ipp.viewAs.payerHint')}</span>
      </div>
      <div className="tabs ipp-tabs" role="tablist" aria-label={tr('ipp.title')} aria-orientation="horizontal">
        {TABS.map(([k, label]) => (
          <button type="button" key={k} ref={el => { tabRefs.current[k] = el; }}
                  id={`${id}-tab-${k}`} role="tab" tabIndex={tab === k ? 0 : -1}
                  aria-controls={`${id}-panel-${k}`} aria-selected={tab === k} className={`tab${tab === k ? ' active' : ''}`}
                  onClick={() => setTab(k)} onKeyDown={e => onTabKeyDown(e, k)}>
            {label}
          </button>
        ))}
      </div>
      {TABS.map(([k]) => (
        <div key={k} id={`${id}-panel-${k}`} className="ipp-panel" role="tabpanel" aria-labelledby={`${id}-tab-${k}`} hidden={tab !== k} tabIndex={0}>
          {tab === k && k === 'balances' && (
            <IppBalancesTab balances={balances} setBalances={setBalances} tips={tips} toast={toast}
                            onOpen={() => { setOpenSlotPrefill(null); setOpening(true); }}
                            onTopUp={setTopUpBal} openRef={openRef} onRefresh={refreshLive} />
          )}
          {tab === k && k === 'payments' && (
            <IppPaymentsTab payments={displayPayments} setPayments={setPayments} tips={tips}
                           onReleased={released} toast={toast} live={live} onRefresh={refreshLive} />
          )}
          {tab === k && k === 'providers' && (
            <IppProvidersTab role={role} live={live}
                             onOpenSlot={live ? (slotId) => { setOpenSlotPrefill(slotId); setOpening(true); } : undefined} />
          )}
          {tab === k && k === 'incoming' && (
            <IppIncomingTab incoming={incoming} setIncoming={setIncoming} tips={tips}
                           onMirrorReleased={mirrorReleased} toast={toast} live={live} />
          )}
          {tab === k && k === 'settings' && <IppMerchantTab toast={toast} live={live} />}
        </div>
      ))}
      {opening && live && <IppLiveOpenDialog tips={tips} toast={toast}
                                             initialSlot={openSlotPrefill}
                                             onClose={() => { setOpening(false); setOpenSlotPrefill(null); }}
                                             returnFocusRef={openRef}
                                             onOpened={refreshLive} />}
      {opening && !live && <IppOpenDialog tips={tips} toast={toast} onClose={() => setOpening(false)} returnFocusRef={openRef}
                                 onOpened={b => setBalances(bs => [...bs, b])} />}
      {topUpBal && (
        <IppTopUpDialog bal={topUpBal} tips={tips} toast={toast} returnFocusRef={topUpRef}
                        onClose={() => setTopUpBal(null)}
                        onToppedUp={(balId, newSlots) => setBalances(bs => bs.map(b =>
                          b.id === balId ? { ...b, policyBackedUp: true, slots: [...b.slots, ...newSlots] } : b
                        ))} />
      )}
    </div>
  );
}

window.ViewProviders = ViewProviders;
