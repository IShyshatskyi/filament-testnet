// src/ipp-shared.jsx — Instant payment providers: mock data, helpers, shared rows
// Tip heights are pure values from ippTipsFromState(state) — never a module-level mutable.
// Units: Beacon Coin on the beacon, Shard Coin on shards. Shards display 1-indexed (chainLabel / shardLabel).

// Tip heights: build once from app state (or defaults) and pass down — never mutate a module global.
const IPP_SECS_PER_BLOCK = { beacon: 600, shard: 37.5 };       // for time estimates only
// Demo baseline for mock rows only (ippMockTip / ippAbs); live tips stay null until the node reports.
const IPP_TIPS_DEFAULT = { beacon: 134_202, shards: {} };
function ippTipsFromState(state) {
  const tips = { beacon: null, shards: {} };
  (state?.chains || []).forEach(c => {
    if (c.is_beacon) tips.beacon = c.height;
    else tips.shards[c.chain_id - 1] = c.height;
  });
  return tips;
}

const IPP_PROVIDERS_MOCK = [
  { id:'northwind', name:'Northwind Pay', source:'registry', slot:212, verified:true,
    feeBps:45, minLock:2_000, maxLock:40_000, margin:300, chains:[null, 1, 2],
    modes:['crypto','fiat'], fiat:'EUR', kyc:'None up to 1 000 Shard Coin per month; ID check above (EU AML rules)', compliance:'Licensed payment institution (DE, EU passport); merchant onboarding with business ID; monthly settlement statement', dispute:'disputes@northwind.example',
    termsHash:'9f2c41aa0e7d5b3c11f08a6e2d94c7b0', endpoint:'https://ipp.northwind.example' },
  { id:'lumen', name:'Lumen Instant', source:'registry', slot:231, verified:true,
    feeBps:30, minLock:4_000, maxLock:20_000, margin:500, chains:[1],
    modes:['crypto'], fiat:null, kyc:'Phone number; ID check above 500 Shard Coin per payment (CH rules)', compliance:'FINMA-supervised (CH); merchant onboarding with commercial register entry; per-payment receipts', dispute:'help@lumen.example',
    termsHash:'51ab07e3c9d2f4a8806b1c35e7f29d44', endpoint:'https://pay.lumen.example' },
  { id:'kiosk', name:'kiosk-pay.local', source:'manual', slot:null, verified:false,
    feeBps:80, minLock:1_000, maxLock:8_000, margin:200, chains:[0],
    modes:['crypto'], fiat:null, kyc:'— (not stated)', compliance:'— (no registry record, no agreement terms)', dispute:'—',
    termsHash:null, endpoint:'http://192.168.1.40:7443' },
];

const IPP_BALANCES_MOCK = [
  { id:'b1', provider:'northwind', isBeacon:false, shardId:1, unlockIn:11_100, policyBackedUp:true,
    slots:[
      { id:'s1', amount:120, state:'available' },
      { id:'s2', amount:120, state:'reserved', payment:'p1' },
      { id:'s3', amount:120, state:'available' },
      { id:'s4', amount:80,  state:'confirming' },   // top-up funding not yet in a block
    ] },
  { id:'b2', provider:'lumen', isBeacon:false, shardId:1, unlockIn:-300, policyBackedUp:true,
    slots:[ { id:'s5', amount:50, state:'recoverable' } ] },   // past H: payer recovers alone
  { id:'b3', provider:'northwind', isBeacon:true, shardId:null, unlockIn:3_500, policyBackedUp:false,
    slots:[ { id:'s6', amount:12, state:'available' }, { id:'s7', amount:12, state:'reserved', payment:'p2' } ] },
];

const IPP_PAYMENTS_MOCK = [
  { id:'p1', provider:'northwind', merchant:'Café Lindgren', isBeacon:false, shardId:1,
    amount:18.4, fee:0.083, mode:'crypto', category:'Goods — takeaway', windowIn:500,
    settleIn:10_600, providerStep:'committed', chainStep:null },
  { id:'p2', provider:'northwind', merchant:'Atelier Sørensen', isBeacon:true, shardId:null,
    amount:9.5, fee:0.043, mode:'fiat', fiatAmount:'€ 212.40', rate:'1 Beacon Coin = € 22.358 (Northwind, 14:02 UTC)',
    category:'Services — repair', windowIn:2_400, settleIn:3_000, providerStep:'committed', chainStep:null },
  { id:'p3', provider:'lumen', merchant:'Bookshop Halde', isBeacon:false, shardId:1,
    amount:6.2, fee:0.019, mode:'crypto', category:'Goods — retail', windowIn:-800,
    settleIn:-500, providerStep:'released', chainStep:'confirmed', txid:'4e1d9c07a2b85f3361c0de92a7f4b1e8' },
  { id:'p4', provider:'northwind', merchant:'GadgetHub', isBeacon:false, shardId:1,
    amount:40, fee:0.18, mode:'crypto', category:'Goods — electronics', windowIn:-200,
    settleIn:10_600, providerStep:'disputed', chainStep:null, caseRef:'NW-2026-10-0418' },
  // Linked to merchant incoming i_shared — Mark delivered on Incoming also advances this row.
  { id:'p_shared', provider:'lumen', merchant:'Corner Café (demo link)', isBeacon:false, shardId:1,
    amount:7.5, fee:0.0225, mode:'crypto', category:'Goods — retail', windowIn:300,
    settleIn:4_000, providerStep:'committed', chainStep:null },
];

// Merchant view: instant payments received (the provider's commitment arrived; payout on delivery).
const IPP_INCOMING_MOCK = [
  { id:'i1', provider:'northwind', merchant:'You', payer:'7c1e…a90b', isBeacon:false, shardId:1,
    amount:42, fee:0.189, mode:'fiat', fiatAmount:'€ 939.04', rate:'1 Shard Coin = € 22.358 (Northwind, 09:14 UTC)',
    category:'Goods — electronics', windowIn:1_800, settleIn:9_000, providerStep:'committed', chainStep:null, order:'#A-1043' },
  { id:'i2', provider:'lumen', merchant:'You', payer:'02bd…3f17', isBeacon:false, shardId:1,
    amount:7.5, fee:0.0225, mode:'crypto', category:'Goods — retail', windowIn:300,
    settleIn:4_000, providerStep:'committed', chainStep:null, order:'#A-1044' },
  { id:'i3', provider:'northwind', merchant:'You', payer:'91aa…0c55', isBeacon:false, shardId:1,
    amount:15, fee:0.0675, mode:'fiat', fiatAmount:'€ 335.37', rate:'1 Shard Coin = € 22.358 (Northwind, 08:40 UTC)',
    category:'Services — repair', windowIn:-50, settleIn:2_000, providerStep:'fiat_paid', chainStep:'confirmed',
    txid:'c0ffee11d2b85f3361c0de92a7f4b1e8', fiatRef:'SEPA NW-88190', order:'#A-1039' },
  { id:'i4', provider:'northwind', merchant:'You', payer:'5e60…d2a1', isBeacon:false, shardId:1,
    amount:23, fee:0.1035, mode:'crypto', category:'Goods — electronics', windowIn:900,
    settleIn:9_000, providerStep:'disputed', chainStep:null, caseRef:'NW-2026-10-0422', order:'#A-1041' },
  // Same payment as payer row p_shared — delivering here updates the Payer → Payments tab.
  { id:'i_shared', provider:'lumen', merchant:'You', payer:'demo…link', isBeacon:false, shardId:1,
    amount:7.5, fee:0.0225, mode:'crypto', category:'Goods — retail', windowIn:300,
    settleIn:4_000, providerStep:'committed', chainStep:null, order:'#A-LINK', mirrorId:'p_shared' },
];

const IPP_MERCHANT_MOCK = [
  { provider:'northwind', accept:true,  mode:'fiat' },
  { provider:'lumen',     accept:true,  mode:'crypto' },
  { provider:'kiosk',     accept:false, mode:'crypto' },
];

// Category → return window W (blocks). Mock values for the payment-request UI.
const IPP_CATEGORIES_MOCK = [
  { id:'goods_takeaway',   label:'Goods — takeaway',    windowBlocks:500 },
  { id:'goods_retail',     label:'Goods — retail',      windowBlocks:2_000 },
  { id:'goods_electronics',label:'Goods — electronics', windowBlocks:8_000 },
  { id:'services_repair',  label:'Services — repair',   windowBlocks:4_000 },
  { id:'digital',          label:'Digital — download',  windowBlocks:200 },
];

// Merchant–provider agreement (mock). Shown from Accept & settlement → View agreement.
function ippAgreement(providerId, mode) {
  const p = ippProvider(providerId);
  if (!p?.verified) return null;
  return {
    provider_id: p.id,
    provider_name: p.name,
    version: `${p.id}-merchant-terms-v3`,
    signed_at: '2026-09-12',
    governing_law: p.id === 'lumen' ? 'CH' : 'DE (EU passport)',
    settlement: mode,
    fiat_currency: mode === 'fiat' ? p.fiat : null,
    dispute: p.dispute,
    compliance: p.compliance,
    terms_hash: p.termsHash,
    liability: 'Provider holds signature until delivery or dispute; merchant liability under local consumer law (mock).',
  };
}

// ── helpers ───────────────────────────────────────────────────────────────────

const ippKind = (isBeacon) => (isBeacon ? 'beacon' : 'shard');
const IPP_UNITS = ['Shard Coin', 'Beacon Coin'];
const ippUnit = (isBeacon) => IPP_UNITS[isBeacon ? 1 : 0];
// The tip the node reported for this chain, or null.
function ippTip(tips, isBeacon, shardId) {
  if (!tips) return null;
  return (isBeacon ? tips.beacon : tips.shards[shardId]) ?? null;
}
// Demo rows only: the reported tip, else the demo baseline. Never feed live UI from this.
function ippMockTip(tips, isBeacon, shardId) {
  const t = ippTip(tips, isBeacon, shardId);
  if (t != null) return t;
  return isBeacon ? IPP_TIPS_DEFAULT.beacon : IPP_TIPS_DEFAULT.beacon * 16;
}
// Mock rows store heights relative to the tip (…In); turn them into absolute heights once.
function ippAbs(row, tips) {
  const t = ippMockTip(tips, row.isBeacon, row.shardId), out = { ...row };
  if ('unlockIn' in row) out.unlockH  = t + row.unlockIn;
  if ('windowIn' in row) out.windowEnd = t + row.windowIn;
  if ('settleIn' in row) out.settleBy  = t + row.settleIn;
  return out;
}
function ippAmt(v, isBeacon) { return `${v.toLocaleString(undefined, { maximumFractionDigits: 4 })} ${ippUnit(isBeacon)}`; }
function ippBlocksToText(blocks, isBeacon) {
  const mins = Math.max(0, blocks) * IPP_SECS_PER_BLOCK[ippKind(isBeacon)] / 60;
  if (mins < 60)   return `~${trn('sent.age.minutes', Math.round(mins))}`;
  if (mins < 2880) return `~${trn('sent.age.hours', Math.round(mins / 60))}`;
  return `~${trn('sent.age.days', Math.round(mins / 1440))}`;
}
function ippPct(bps) { return `${(bps / 100).toLocaleString(undefined, { minimumFractionDigits: 2 })} %`; }
function ippProvider(id) { return IPP_PROVIDERS_MOCK.find(p => p.id === id); }
function ippChainName(isBeacon, shardId) { return chainLabel(isBeacon, shardId); }

const SLOT_KIND = { available: 'ok', reserved: 'acc', confirming: 'warn', recoverable: 'ok', paid: 'ok' };

// Categories come in English from the demo rows and from the payment request; unknown ones are shown as received.
const IPP_CATEGORY_KEYS = {
  'Goods — takeaway': 'ipp.cat.takeaway', 'Goods — retail': 'ipp.cat.retail', 'Goods — electronics': 'ipp.cat.electronics',
  'Services — repair': 'ipp.cat.repair', 'Digital — download': 'ipp.cat.digital', 'Instant payment': 'offer.heldTitle',
};
function ippCategoryText(category) { return IPP_CATEGORY_KEYS[category] ? tr(IPP_CATEGORY_KEYS[category]) : category; }

function IppPreviewBanner() {
  return (
    <div className="ipp-banner" role="note">
      <span aria-hidden="true"><Icon name="info" size={16} /></span>
      <span>{trRich('ipp.preview')}</span>
    </div>
  );
}

// All values are mock.
function ippCommitment(pay) {
  const p = ippProvider(pay.provider);
  const hex = (seed, n) => Array.from({ length: n }, (_, i) => ((seed * 31 + i * 17) % 256).toString(16).padStart(2, '0')).join('');
  const seed = pay.id.charCodeAt(1) || 7;
  const c = {
    version: 1,
    provider_id: p.slot != null ? `beacon slot #${p.slot}` : '— (not registered)',
    scheme: '0 · S0 native escrow',
    merchant_id: pay.merchant === 'You' ? 'merchant-5521 (you)' : pay.merchant,
    payment_request_id: `req-${hex(seed, 6)}`,
    chain_id: pay.isBeacon ? 0 : pay.shardId + 1,
    escrow_outpoints: [`(${fmtHeight(pay.windowEnd - 2_000)}, ${seed % 4})`],
    amount_atoms: Math.round(pay.amount * 1e8),
    settlement: pay.mode,
    fee_atoms: Math.round(pay.fee * 1e8),
    fee_payer: 'payer',
    category: pay.category,
    window_end: `#${fmtHeight(pay.windowEnd)}`,
    settle_by: `#${fmtHeight(pay.settleBy)}`,
    agreement_hash: hex(seed + 3, 16),
    kyc_level: p.id === 'kiosk' ? 'none' : 'basic (under threshold)',
    compliance_profile: p.slot != null ? `${p.id}-merchant-terms-v3` : '—',
    issued_at: '2026-10-21T09:14:00Z',
    expires_at: '2026-10-21T09:24:00Z',
  };
  if (pay.mode === 'fiat') {
    Object.assign(c, { fiat_amount: pay.fiatAmount, fiat_currency: p.fiat, rate: pay.rate, rate_source: p.name, rate_time: '2026-10-21T09:14:00Z' });
  }
  return { fields: c, signature: hex(seed + 9, 32) };
}

const IPP_COMMIT_GROUPS = [
  ['who', ['version', 'provider_id', 'scheme', 'merchant_id', 'payment_request_id', 'agreement_hash']],
  ['kyc', ['kyc_level', 'compliance_profile']],
  ['what', ['chain_id', 'escrow_outpoints', 'amount_atoms', 'fee_atoms', 'fee_payer', 'settlement']],
  ['fiat', ['fiat_amount', 'fiat_currency', 'rate', 'rate_source', 'rate_time']],
  ['when', ['category', 'window_end', 'settle_by', 'issued_at', 'expires_at']],
];

function IppCommitmentDialog({ pay, opener, onClose, toast }) {
  const { fields, signature } = ippCommitment(pay);
  const id = React.useId();
  const closeRef = React.useRef(null);
  React.useEffect(() => {
    const back = opener || document.activeElement;
    closeRef.current?.focus();
    const onKey = (e) => { if (e.key === 'Escape') { e.preventDefault(); onClose(); } };
    window.addEventListener('keydown', onKey);
    return () => { window.removeEventListener('keydown', onKey); if (back?.isConnected) back.focus(); };
  }, [onClose, opener]);
  const json = JSON.stringify({ ...fields, signature }, null, 2);
  return (
    <div className="ipp-overlay" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="ipp-dialog card ipp-commit" role="dialog" aria-modal="true" aria-labelledby={`${id}-h`}>
        <div className="contact-form-head ipp-dialog-head">
          <h3 id={`${id}-h`}>{tr('ipp.commit.title')} <span className="pill acc ipp-mock-pill">{tr('ipp.mock')}</span></h3>
          <button type="button" ref={closeRef} className="toolbtn ghost" onClick={onClose} aria-label={tr('common.close')}><Icon name="close" size={14} /></button>
        </div>
        <div className="hint">{tr('ipp.commit.hint', { name: ippProvider(pay.provider).name })}</div>
        {IPP_COMMIT_GROUPS.filter(([, keys]) => keys.some(k => k in fields)).map(([title, keys]) => (
          <section key={title} className="ipp-commit-group" aria-label={tr(`ipp.commit.group.${title}`)}>
            <div className="k-label">{tr(`ipp.commit.group.${title}`)}</div>
            <dl className="ipp-terms" dir="ltr">
              {keys.filter(k => k in fields).map(k => (
                <React.Fragment key={k}>
                  <dt className="mono">{k}</dt>
                  <dd className={/hash|outpoints|id$/.test(k) ? 'mono' : ''}>{Array.isArray(fields[k]) ? fields[k].join(', ') : String(fields[k])}</dd>
                </React.Fragment>
              ))}
            </dl>
          </section>
        ))}
        <section className="ipp-commit-group" aria-label={tr('ipp.commit.signature')}>
          <div className="k-label">{tr('ipp.commit.signature')}</div>
          <div className="mono ipp-commit-sig">{signature}</div>
          <div className="hint">{trRich('ipp.commit.signatureHint', { formula: 'BLAKE3("shisha/ipp/commitment/v1" ‖ fields)' })}</div>
        </section>
        <div className="cnt-form-actions ipp-form-actions">
          <button type="button" className="toolbtn" onClick={() => { copyText(json); toast(tr('ipp.commit.copied'), 'ok'); }}>{tr('ipp.copyJson')}</button>
          <button type="button" className="btn-primary" onClick={onClose}>{tr('common.close')}</button>
        </div>
      </div>
    </div>
  );
}

const PROVIDER_STEPS = ['signed', 'committed', 'released'];
const CHAIN_STEPS    = ['broadcast', 'in_block', 'confirmed'];

// `names` replaces the text of single steps: { signed: 'ipp.step.signedPayer' }.
function IppTrack({ kind, label, steps, current, extraBad, names = {} }) {
  const text = s => tr(names[s] || `ipp.step.${s}`);
  const idx = current ? steps.indexOf(current) : -1;
  return (
    <div className={`ipp-track ipp-track-${kind}`}>
      <div className="k-label">{label}</div>
      <ol className="ipp-steps" aria-label={label}>
        {steps.map((s, i) => (
          <li key={s} className={`${i <= idx ? 'done' : ''}${i === idx && !extraBad ? ' current' : ''}`}
              aria-current={i === idx && !extraBad ? 'step' : undefined}>
            <span className="ipp-step-dot" aria-hidden="true">{i <= idx && <Icon name={i === idx && !extraBad ? 'chevron' : 'check'} size={10} />}</span>
            <span>{text(s)}</span>
          </li>
        ))}
        {extraBad && <li className="bad current" aria-current="step"><span className="ipp-step-dot" aria-hidden="true"><Icon name="alert" size={10} /></span><span>{text(extraBad)}</span></li>}
      </ol>
    </div>
  );
}

// variant: 'payer' | 'merchant' — same card layout; copy and actions differ by role.
function IppPaymentRow({ pay, tips, variant = 'payer', onMarkDelivered, onReport, onViewCommitment, onPostSettlementRefund }) {
  const merchant = variant === 'merchant';
  const p = pay.live ? null : ippProvider(pay.provider);
  const providerName = p?.name || pay.providerName || tr('offer.provider');
  const tip = pay.live ? (pay.tipHeight ?? null) : ippMockTip(tips, pay.isBeacon, pay.shardId);
  const disputed = pay.providerStep === 'disputed';
  const providerSteps = disputed ? ['signed', 'committed']
    : pay.mode === 'fiat' ? [...PROVIDER_STEPS, 'fiat_paid'] : PROVIDER_STEPS;
  const inWindow = tip != null && tip < pay.windowEnd;
  const paidOut = pay.mode === 'fiat' ? pay.providerStep === 'fiat_paid' : pay.chainStep === 'confirmed';
  // Live merchant row the provider no longer completes: its settle-by height is behind the verified tip.
  const pastSettle = merchant && pay.live && pay.providerStep === 'committed' && tip != null && tip >= pay.settleBy;
  // Only the nodes can say that it did not arrive: a release at the window end sends the merchant no message.
  const settleLapsed = pastSettle && pay.onChain === 'pending';
  const unanswered = !merchant && pay.heldState === 'unanswered';
  const badge = merchant
    ? (disputed ? ['bad', tr('ipp.pay.disputedByPayer', { name: providerName })]
      : pay.onChain === 'spent_elsewhere' ? ['bad', tr('ipp.pay.spentElsewhere')]
      : settleLapsed ? ['bad', tr('ipp.pay.lapsed', { height: `#${fmtHeight(pay.settleBy)}`, name: providerName })]
      : pastSettle ? ['warn', tr('ipp.pay.notKnown', { height: `#${fmtHeight(pay.settleBy)}` })]
      : paidOut ? ['ok', pay.mode === 'fiat' ? tr('ipp.pay.fiatOut', { ref: pay.fiatRef }) : tr('ipp.pay.received')]
      : pay.onChain === 'received' ? ['ok', tr('ipp.pay.inBlock', { height: `#${fmtHeight(pay.paidHeight)}`, n: pay.confirmations })]
      : pay.providerStep === 'committed' ? ['acc', tr('ipp.pay.deliver', { name: providerName })]
      : ['acc', tr('ipp.pay.settling')])
    : (disputed ? ['bad', tr('ipp.pay.returns')]
      : unanswered ? ['warn', tr('ipp.held.state.unanswered')]
      : (pay.providerStep === 'released' || pay.providerStep === 'fiat_paid')
        ? (pay.chainStep === 'confirmed' ? ['ok', tr('ipp.pay.paid')] : ['acc', tr('ipp.pay.confirming')])
        : ['acc', tr('offer.mock.held', { name: providerName })]);
  const title = merchant
    ? (pay.live ? tr('ipp.pay.payment', { id: shortHash(pay.order || pay.id, 8, 6) }) : tr('ipp.pay.order', { id: pay.order }))
    : (pay.merchant || tr('term.merchant'));
  const subtitle = merchant
    ? trRich('ipp.pay.fromPayer', { category: ippCategoryText(pay.category), payer: pay.payer, chain: ippChainName(pay.isBeacon, pay.shardId), name: providerName })
    : tr('ipp.pay.via', { category: ippCategoryText(pay.category), chain: ippChainName(pay.isBeacon, pay.shardId), name: providerName });
  const amountMain = merchant && pay.mode === 'fiat' ? pay.fiatAmount : ippAmt(pay.amount, pay.isBeacon);
  const amountHint = merchant
    ? (pay.mode === 'fiat' ? tr('ipp.pay.fiatPayout', { amount: ippAmt(pay.amount, pay.isBeacon) }) : tr('ipp.pay.onChain'))
    : tr(pay.mode === 'fiat' ? 'ipp.pay.feeFiat' : 'ipp.pay.fee', { fee: ippAmt(pay.fee, pay.isBeacon), fiat: pay.fiatAmount });
  const stepNames = merchant ? { signed: 'ipp.step.signedPayer', fiat_paid: 'ipp.step.fiatPaidYou' } : {};

  return (
    <div className="card ipp-pay">
      <div className="ipp-pay-head">
        <div className="ipp-identity">
          <div className="ipp-bal-title" dir="auto">{title}</div>
          <div className="hint">{subtitle}</div>
        </div>
        <div className="ipp-pay-amt">
          <div className="mono">{amountMain}</div>
          <div className="hint">{amountHint}</div>
        </div>
      </div>
      <div className="ipp-pay-status" role="status"><Pill kind={badge[0]}>{badge[1]}</Pill></div>
      <div className="ipp-tracks">
        <IppTrack kind="provider" label={tr('offer.provider')} steps={providerSteps} current={disputed ? 'committed' : pay.providerStep}
                  extraBad={disputed ? 'disputed' : null} names={stepNames} />
        <IppTrack kind="chain" label={tr('ipp.chain')} steps={CHAIN_STEPS} current={pay.chainStep} />
      </div>
      <div className="ipp-pay-meta hint">
        {/* Without a commitment there are no agreed heights to show. */}
        {unanswered ? tr('ipp.held.unansweredHint') : <>
        {tr('ipp.pay.windowEnds', { height: `#${fmtHeight(pay.windowEnd)}` })}
        {' '}({tip == null
          ? tr('ipp.notSynced')
          : [inWindow ? tr('ipp.left', { time: ippBlocksToText(pay.windowEnd - tip, pay.isBeacon) }) : tr('ipp.pay.windowEnded'),
             pay.tipFromCheck && tr('ipp.pay.asOf', { height: `#${fmtHeight(tip)}` })].filter(Boolean).join(' · ')})
        {' · '}{tr(merchant ? 'ipp.pay.settleByProvider' : 'ipp.pay.settleBy', { height: `#${fmtHeight(pay.settleBy)}` })}
        </>}
        {pay.mode === 'fiat' && <> · {tr('ipp.pay.rate', { rate: pay.rate })}</>}
        {pay.caseRef && <> · {trRich('ipp.pay.case', { ref: pay.caseRef })}{p?.dispute ? <> (<span dir="ltr">{p.dispute}</span>)</> : ''}</>}
        {pay.txid && <> · {trRich('ipp.pay.tx', { txid: shortHash(pay.txid) })}</>}
        {!merchant && pay.fiatRef && <> · {trRich('ipp.pay.fiatRef', { ref: pay.fiatRef })}</>}
      </div>
      <div className="ipp-bal-actions">
        {merchant ? (
          <>
            {!disputed && !pastSettle && pay.onChain !== 'spent_elsewhere' && pay.providerStep === 'committed' && (
              <button type="button" className="toolbtn primary" onClick={() => onMarkDelivered(pay)}>{tr('ipp.pay.markDelivered')}</button>
            )}
            {paidOut && !pay.refunded && onPostSettlementRefund && (
              <button type="button" className="toolbtn" onClick={() => onPostSettlementRefund(pay)}
                      title={tr('ipp.pay.refundHint')}>{tr('ipp.pay.refund')}</button>
            )}
            {pay.refunded && <Pill kind="ok">{tr('ipp.pay.refunded', { txid: pay.refundTxid ? shortHash(pay.refundTxid) : tr('ipp.mock') })}</Pill>}
          </>
        ) : (
          <>
            {!disputed && (unanswered || (pay.providerStep === 'committed' && (pay.live ? tip == null || inWindow : inWindow))) && (
              <button type="button" className="toolbtn" onClick={() => onReport(pay)}>{tr('ipp.pay.report')}</button>
            )}
            {!pay.live && !disputed && pay.providerStep === 'committed' && (
              <button type="button" className="toolbtn ghost" onClick={() => onMarkDelivered(pay)}>{tr('ipp.pay.simulate')}</button>
            )}
          </>
        )}
        {!pay.live && (
          <button type="button" className="toolbtn ghost" onClick={e => onViewCommitment({ pay, opener: e.currentTarget })}>{tr('ipp.pay.commitment')}</button>
        )}
      </div>
    </div>
  );
}

// ── Live escrow balances (IPP D14) ────────────────────────────────────────────
// Maps Filament `/escrow` rows into the shape IppBalanceCard / IppWalletSummary use.
const IPP_ATOMS = 1e8;
// A slot spent by a held payment is "reserved" until that payment is in a block, then "paid".
function ippLiveBalance(v) {
  const isBeacon = v.shard_id === null || v.shard_id === undefined;
  const payments = (v.payments || []).map(p => ({
    id: p.payment_request_id, state: p.state, txid: p.txid_hex, merchant: p.merchant_hex,
    amount: p.amount_atoms / IPP_ATOMS, fee: p.fee_atoms / IPP_ATOMS, amountAtoms: p.amount_atoms, feeAtoms: p.fee_atoms,
    windowEnd: p.window_end_height, settleBy: p.settle_by_height,
    outpoints: p.outpoints || [], caseRef: p.dispute_case_ref || null,
  }));
  const slotState = (o) => {
    const p = payments.find(x => x.outpoints.some(r => r.height === o.height && r.output_idx === o.output_idx));
    if (!p) return 'available';
    return p.state === 'spent' ? 'paid' : 'reserved';
  };
  return {
    id: v.id, live: true, provider: null, providerName: v.provider_label || tr('offer.provider'),
    isBeacon, shardId: isBeacon ? null : v.shard_id, unlockH: v.unlock_height,
    policyBackedUp: !!v.backed_up, policyHash: v.policy_hash_hex, escrowState: v.state,
    providerUrl: v.provider_url || null,
    providerSlotId: v.provider_slot_id ?? null,
    metaHash: v.meta_hash_hex || null,
    termsHash: v.terms_hash_hex || null,
    schemes: Array.isArray(v.provider_schemes) ? v.provider_schemes : [],
    endpointSource: v.endpoint_source || null,
    tipHeight: v.tip_height ?? null, lastPayTip: v.last_pay_tip ?? null,
    maxWindow: v.max_window_blocks ?? 0, margins: v.margins || null, payments,
    slots: (v.outpoints || []).map(o => ({
      id: `${o.height}:${o.output_idx}`, amount: o.value_atoms / IPP_ATOMS, state: slotState(o), outpoint: o,
    })),
  };
}

// D15/D16 scheme catalog labels (BitGo / IPP multi-scheme). Unknown ids stay numeric.
function ippSchemeLabel(id) {
  const n = Number(id);
  return [0, 1, 2, 3].includes(n) ? tr(`ipp.scheme.${n}`) : tr('ipp.scheme.other', { id });
}
/** D16 flow label: never call a no-escrow / S3-only rail “IPP”. */
function ippFlowLabel(schemes, commitmentScheme) {
  const ids = Array.isArray(schemes) ? schemes.map(Number).filter(n => Number.isInteger(n)) : [];
  const cScheme = commitmentScheme == null || commitmentScheme === '' ? null : Number(commitmentScheme);
  if (cScheme === 3 || (ids.length && !ids.includes(0) && ids.includes(3))) {
    return tr('ipp.flow.partner');
  }
  if (cScheme === 1 || (ids.includes(0) && ids.includes(1))) {
    return tr('ipp.flow.s1');
  }
  if (cScheme === 2 || (ids.includes(0) && ids.includes(2))) {
    return tr('ipp.flow.s2');
  }
  if (cScheme === 0 || ids.length === 0 || (ids.length === 1 && ids[0] === 0) || ids.includes(0)) {
    return tr('ipp.flow.s0');
  }
  return ids.map(ippSchemeLabel).join(', ');
}
function ippEndpointSourceLabel(src) {
  if (src === 'verified_meta') return tr('ipp.endpoint.meta');
  if (src === 'paste') return tr('ipp.endpoint.paste');
  if (src === 'none') return tr('ipp.none');
  return src || tr('common.notAvailable');
}

// Held payments that need the payer's attention: past settle-by and not seen in a block.
const IPP_HELD_ALERT = { late: 'warn', at_risk: 'bad', recoverable: 'bad' };

// Prepaid / escrow list for Wallet summary and Providers.
// Offline demo: labelled mock. Live backend: real escrows only — never Northwind sample rows.
function useIppPrepaidBalances(state) {
  const backendActive = !!(state && state._backendUrl);
  const tips = React.useMemo(() => ippTipsFromState(state), [state]);
  const mockBalances = React.useMemo(
    () => IPP_BALANCES_MOCK.map(r => ippAbs(r, tips)),
    [tips],
  );
  const [liveBalances, setLiveBalances] = React.useState(null);
  const [error, setError] = React.useState('');
  // Escrows belong to the selected account over HTTP, to main in the desktop app (R-48): never show one account's
  // balances under another.
  const account = usePaymentAccount();
  React.useEffect(() => { setLiveBalances(null); setError(''); }, [account]);

  const refresh = React.useCallback(async () => {
    if (!backendActive) return;
    const r = await window.filamentEscrow?.list();
    if (!r || r.offline) {
      setLiveBalances(prev => (prev == null ? [] : prev));
      return;
    }
    if (r.ok) {
      setLiveBalances((r.data || []).map(ippLiveBalance));
      setError('');
    } else {
      setError(trServer(r.error));
      setLiveBalances(prev => (prev == null ? [] : prev));
    }
  }, [backendActive, account]);

  React.useEffect(() => {
    if (!backendActive) {
      setLiveBalances(null);
      setError('');
      return;
    }
    refresh();
    const t = setInterval(refresh, 15_000);
    return () => clearInterval(t);
  }, [backendActive, refresh]);

  if (!backendActive) {
    return { mode: 'mock', balances: mockBalances, error: '', loading: false, refresh: () => {} };
  }
  return {
    mode: 'live',
    balances: liveBalances ?? [],
    error,
    loading: liveBalances === null,
    refresh,
  };
}

// ── Scan to Pay: instant payment offer ────────────────────────────────────────
// Shown by view-scan-pay.jsx under the payment preview. Offline mock assumes the request accepts
// the two registry providers below. Live: real escrows via filamentIpp.pay (S0) — never invent.

const IPP_SCAN_ACCEPTS = ['northwind', 'lumen'];
const IPP_SCAN_WINDOW = 500;            // blocks; would come from the request's category
// On-chain fee floor for a live Scan&Pay (same atoms as recovery default; node may refuse lower).
const IPP_SCAN_FEE_ATOMS = 10_000;

function ippScanOptions(shardId, amount, tips) {
  const balances = IPP_BALANCES_MOCK.map(r => ippAbs(r, tips));
  const options = [], reasons = [];
  if (!(amount > 0)) return { options, reasons: [tr('offer.noAmount')] };
  IPP_SCAN_ACCEPTS.forEach(pid => {
    const p = ippProvider(pid);
    const bal = balances.find(b => b.provider === pid && !b.isBeacon && b.shardId === shardId);
    if (!bal) { reasons.push(tr('offer.noBalanceWith', { name: p.name, shard: shardLabel(shardId) })); return; }
    const fee = Math.round(amount * p.feeBps) / 10_000;
    const left = bal.unlockH - ippMockTip(tips, false, shardId);
    if (left <= 0) { reasons.push(tr('offer.unlocked', { name: p.name })); return; }
    if (left < IPP_SCAN_WINDOW + p.margin) {
      reasons.push(tr('offer.tooSoon', { name: p.name, time: ippBlocksToText(left, false) }));
      return;
    }
    const slot = bal.slots.find(sl => sl.state === 'available' && sl.amount >= amount + fee);
    if (!slot) { reasons.push(tr('offer.noSlot', { name: p.name, amount: ippAmt(amount + fee, false) })); return; }
    options.push({ p, bal, slot, fee });
  });
  return { options, reasons };
}

/** Live prepaid options that can pay `amount` on `shardId` to `merchantTo`. */
function ippLiveScanOptions(balances, shardId, amount) {
  const options = [], reasons = [];
  if (!(amount > 0)) return { options, reasons: [tr('offer.noAmount')] };
  const feeCoins = IPP_SCAN_FEE_ATOMS / IPP_ATOMS;
  const need = amount + feeCoins;
  const onShard = (balances || []).filter(b => !b.isBeacon && b.shardId === shardId);
  if (onShard.length === 0) {
    return { options, reasons: [tr('offer.noBalance', { shard: shardLabel(shardId) })] };
  }
  for (const bal of onShard) {
    const name = bal.providerName || tr('offer.provider');
    if (!bal.providerUrl) {
      reasons.push(tr('offer.noEndpoint', { name }));
      continue;
    }
    if (bal.escrowState === 'empty') {
      reasons.push(tr('offer.noFunding', { name }));
      continue;
    }
    if (bal.escrowState === 'closing') {
      reasons.push(tr('offer.closing', { name }));
      continue;
    }
    if (bal.escrowState === 'recoverable') {
      reasons.push(tr('offer.unlocked', { name }));
      continue;
    }
    if (bal.escrowState && bal.escrowState !== 'open' && bal.escrowState !== 'unknown') {
      reasons.push(tr('offer.state', { name, state: bal.escrowState }));
      continue;
    }
    if (bal.lastPayTip != null && bal.tipHeight != null && bal.tipHeight > bal.lastPayTip) {
      reasons.push(tr('offer.pastTip', { name, height: `#${fmtHeight(bal.lastPayTip)}` }));
      continue;
    }
    const avail = bal.slots.filter(s => s.state === 'available').reduce((a, s) => a + s.amount, 0);
    const slot = bal.slots.find(s => s.state === 'available' && s.amount >= need);
    if (avail < need || !slot) {
      reasons.push(tr('offer.need', { name, need: ippAmt(need, false), have: ippAmt(avail, false) }));
      continue;
    }
    options.push({ bal, slot, fee: feeCoins, feeAtoms: IPP_SCAN_FEE_ATOMS });
  }
  return { options, reasons };
}

function merchantToOk(to) {
  return typeof to === 'string' && /^[0-9a-fA-F]{64}$/.test(to.trim());
}

function IppLiveScanPayOffer({ shardId, amount, merchantTo, requestId, toast, state }) {
  const prepaid = useIppPrepaidBalances(state);
  const [busyId, setBusyId] = React.useState(null);
  const [result, setResult] = React.useState(null);
  const to = (merchantTo || '').trim();
  const { options, reasons } = React.useMemo(
    () => ippLiveScanOptions(prepaid.balances, shardId, amount),
    [prepaid.balances, shardId, amount, currentLocale()],
  );

  // One id per payment on this screen: a second click after a lost answer sends the same payment again.
  const reqId = React.useMemo(
    () => (requestId && String(requestId).trim()) || `scan-${Date.now().toString(36)}`,
    [requestId, shardId, amount, to],
  );
  // Not while a request is running: its payment has no answer yet.
  const unanswered = busyId == null && prepaid.balances.find(b => b.payments.some(p => p.id === reqId && p.state === 'unanswered'));

  const pay = async (o) => {
    if (!merchantToOk(to)) {
      toast(tr('offer.badMerchant'), 'err');
      return;
    }
    if (!window.filamentIpp?.pay) {
      toast(tr('offer.unavailable'), 'err');
      return;
    }
    setBusyId(o.bal.id);
    const r = await window.filamentIpp.pay(o.bal.id, {
      to_hex: to,
      amount_atoms: Math.round(amount * IPP_ATOMS),
      fee_atoms: o.feeAtoms,
      payment_request_id: reqId,
    });
    setBusyId(null);
    if (!r.ok) { toast(tr('offer.failed', { error: trServer(r.error) }), 'err'); prepaid.refresh?.(); return; }
    setResult({ ...r.data, providerName: o.bal.providerName, balId: o.bal.id });
    toast(tr('offer.committedToast'), 'ok');
    prepaid.refresh?.();
  };

  if (prepaid.loading) {
    return (
      <div className="card ipp-scan-card isw-offer isw-offer-live isw-live-card" role="group" aria-label={tr('offer.title')}>
        <div className="ipp-scan-head isw-live-head">
          <div className="ipp-bal-title isw-title">{tr('offer.title')}</div>
          <div className="isw-live-badges">
            <Pill kind="ok">{tr('app.live')}</Pill>
            <Pill kind="acc">{tr('ipp.badge.s0')}</Pill>
          </div>
        </div>
        <div className="hint isw-live-loading" role="status" aria-live="polite">{tr('offer.loading')}</div>
      </div>
    );
  }

  if (result) {
    const c = result.commitment || {};
    const settleBy = c.settle_by_height != null ? `#${fmtHeight(c.settle_by_height)}` : tr('common.notAvailable');
    const txid = result.txid ? shortHash(result.txid) : tr('common.notAvailable');
    return (
      <div className="card ipp-scan-card isw-offer isw-offer-held isw-live-card isw-live-held-card"
           role="status" aria-live="polite" aria-label={tr('offer.heldTitle')}>
        <div className="ipp-scan-head isw-live-head">
          <div className="ipp-bal-title isw-title">{tr('offer.heldTitle')}</div>
          <div className="isw-live-badges">
            <Pill kind="ok">{tr('app.live')}</Pill>
            <Pill kind="acc">{tr('ipp.badge.s0')}</Pill>
            <Pill kind="ok">{tr('offer.heldBy', { name: result.providerName || tr('offer.provider') })}</Pill>
          </div>
        </div>
        <div className="isw-live-held">
          <div className="hint isw-live-held-copy">
            {c.fee_atoms != null
              ? tr('offer.committedFee', { amount: ippAmt((c.amount_atoms || 0) / IPP_ATOMS, false), fee: ippAmt(c.fee_atoms / IPP_ATOMS, false) })
              : tr('offer.committed', { amount: ippAmt((c.amount_atoms || 0) / IPP_ATOMS, false) })}{' '}
            {tr('offer.merchantChecks')}
          </div>
          <dl className="summary-list isw-live-settlement">
            <div className="summary-row">
              <dt className="k">{tr('offer.settleBy')}</dt>
              <dd className="v mono">{settleBy}</dd>
            </div>
            <div className="summary-row">
              <dt className="k">{tr('sent.col.tx')}</dt>
              <dd className="v mono isw-live-txid">{txid}</dd>
            </div>
          </dl>
          <div className="isw-live-actions">
            {result.offer && (
              <button type="button" className="toolbtn"
                      onClick={async () => {
                        const text = JSON.stringify(result.offer);
                        try {
                          await navigator.clipboard.writeText(text);
                          toast(tr('offer.copied'), 'ok');
                        } catch {
                          toast(tr('offer.copyFailed'), 'err');
                        }
                      }}>
                {tr('offer.copy')}
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  if (!merchantToOk(to)) {
    return (
      <div className="card ipp-scan-card isw-offer isw-offer-live isw-live-card" role="group" aria-label={tr('offer.title')}>
        <div className="ipp-scan-head isw-live-head">
          <div className="ipp-bal-title isw-title">{tr('offer.title')}</div>
          <div className="isw-live-badges">
            <Pill kind="ok">{tr('app.live')}</Pill>
            <Pill kind="acc">{tr('ipp.badge.s0')}</Pill>
          </div>
        </div>
        <div className="hint isw-live-merchant" role="note">
          {tr('offer.needsAddress')}
        </div>
      </div>
    );
  }

  return (
    <div className="card ipp-scan-card isw-offer isw-offer-live isw-live-card" role="group" aria-label={tr('offer.title')}>
      <div className="ipp-scan-head isw-live-head">
        <div className="isw-heading">
          <div className="ipp-bal-title isw-title">{tr('offer.title')}</div>
          <div className="hint">
            {tr('offer.from', { shard: shardLabel(shardId), fee: ippAmt(IPP_SCAN_FEE_ATOMS / IPP_ATOMS, false) })}
          </div>
        </div>
        <div className="isw-live-badges">
          <Pill kind="ok">{tr('app.live')}</Pill>
          <Pill kind="acc">{tr('ipp.badge.s0')}</Pill>
        </div>
      </div>
      <div className="ipp-scan isw-live-options">
        {unanswered && (
          <div className="alert-banner warn" role="alert">
            <span aria-hidden="true"><Icon name="alert" size={14} /></span>
            <div className="body">{tr('offer.unanswered', { name: unanswered.providerName })}</div>
          </div>
        )}
        {!unanswered && options.map(o => (
          <div key={o.bal.id} className="ipp-scan-opt isw-live-option" role="group" aria-label={o.bal.providerName}>
            <div className="ipp-identity isw-live-identity">
              <div className="isw-live-provider">
                <div className="ipp-bal-title isw-provider-title">{o.bal.providerName || tr('offer.provider')}</div>
                <div className="hint">
                  {tr('offer.samSlot', { n: o.bal.providerSlotId ?? tr('common.notAvailable') })}
                </div>
              </div>
              <dl className="summary-list isw-live-facts">
                <div className="summary-row">
                  <dt className="k">{tr('offer.unlockHeight')}</dt>
                  <dd className="v mono">#{fmtHeight(o.bal.unlockH)}</dd>
                </div>
                <div className="summary-row">
                  <dt className="k">{tr('offer.payUntil')}</dt>
                  <dd className="v mono">
                    {o.bal.lastPayTip != null ? `#${fmtHeight(o.bal.lastPayTip)}` : tr('common.notAvailable')}
                  </dd>
                </div>
                <div className="summary-row isw-live-available">
                  <dt className="k">{tr('send.available')}</dt>
                  <dd className="v mono">{ippAmt(o.slot.amount, false)}</dd>
                </div>
              </dl>
            </div>
            <button type="button" className="btn-primary isw-pay isw-live-pay"
                    disabled={busyId != null}
                    onClick={() => pay(o)}>
              {busyId === o.bal.id ? tr('common.working') : `${tr('offer.title')} · ${ippAmt(amount + o.fee, false)}`}
            </button>
          </div>
        ))}
        {!unanswered && options.length === 0 && (
          <div className="empty-state">{tr('offer.impossible')}</div>
        )}
        {!unanswered && reasons.length > 0 && (
          <ul className="ipp-scan-reasons isw-live-reasons" aria-label={tr('offer.why')}>
            {reasons.map(r => <li key={r}>{r}</li>)}
          </ul>
        )}
        {prepaid.error && (
          <div className="hint" role="alert" style={{ marginTop: 8 }}>{tr('offer.refreshFailed', { error: trServer(prepaid.error) })}</div>
        )}
      </div>
    </div>
  );
}

function IppScanPayOffer({ shardId, amount, toast, state, merchantTo, requestId }) {
  const tips = React.useMemo(() => ippTipsFromState(state), [state]);
  const [held, setHeld] = React.useState(null);
  // Live Filament: real escrows only — never Northwind/Lumen next to a live wallet.
  if (state && state._backendUrl) {
    return (
      <IppLiveScanPayOffer
        shardId={shardId}
        amount={amount}
        merchantTo={merchantTo}
        requestId={requestId}
        toast={toast}
        state={state}
      />
    );
  }
  const { options, reasons } = ippScanOptions(shardId, amount, tips);
  if (held) {
    return (
      <div className="card ipp-scan-card isw-offer isw-offer-held" role="status" aria-live="polite" aria-label={tr('offer.heldTitle')}>
        <div className="ipp-scan-head">
          <div className="ipp-bal-title isw-title">{tr('offer.heldTitle')}</div>
          <Pill kind="acc">{tr('app.mock')}</Pill>
        </div>
        <div className="ipp-scan isw-held">
          <Pill kind="acc">{tr('offer.mock.held', { name: held.p.name })}</Pill>
          <div className="hint">{tr('offer.mock.signed', { amount: ippAmt(amount, false), fee: ippAmt(held.fee, false), slot: held.bal.slots.indexOf(held.slot) + 1 })}</div>
        </div>
      </div>
    );
  }
  return (
    <div className="card ipp-scan-card isw-offer" role="group" aria-label={tr('offer.title')}>
      <div className="ipp-scan-head">
        <div className="isw-heading">
          <div className="ipp-bal-title isw-title">{tr('offer.title')}</div>
          <div className="hint">{tr('offer.mock.intro', { a: ippProvider(IPP_SCAN_ACCEPTS[0]).name, b: ippProvider(IPP_SCAN_ACCEPTS[1]).name })}</div>
        </div>
        <Pill kind="acc">{tr('app.mock')}</Pill>
      </div>
      <div className="ipp-scan">
        {options.map(o => (
          <div key={o.p.id} className="ipp-scan-opt" role="group" aria-label={o.p.name}>
            <div className="ipp-identity">
              <div className="ipp-bal-title isw-provider-title">{o.p.name}</div>
              <div className="hint">{tr('offer.mock.terms', { percent: ippPct(o.p.feeBps), fee: ippAmt(o.fee, false), n: IPP_SCAN_WINDOW, time: ippBlocksToText(IPP_SCAN_WINDOW, false) })}</div>
            </div>
            <button type="button" className="btn-primary isw-pay"
                    onClick={() => { setHeld(o); toast(tr('offer.mock.toast', { name: o.p.name }), 'ok'); }}>
              {tr('offer.title')} · {ippAmt(amount + o.fee, false)}
            </button>
          </div>
        ))}
        {options.length === 0 && <div className="empty-state">{tr('offer.mock.impossible')}</div>}
        {reasons.length > 0 && (
          <ul className="ipp-scan-reasons" aria-label={tr('offer.why')}>
            {reasons.map(r => <li key={r}>{r}</li>)}
          </ul>
        )}
      </div>
    </div>
  );
}
window.IppScanPayOffer = IppScanPayOffer;

// ── Wallet: balance split ─────────────────────────────────────────────────────
// Spendable = on-chain wallet. Prepaid = live escrows when a backend is up; labelled mock
// only in offline demo.

/** What unfinished payments use: being sent, change coming back, stuck, and the total the balance still shows. */
function InFlightLines({ flight, total, beaconTotal }) {
  const rows = [['Shard Coin', flight.shard, total], ['Beacon Coin', flight.beacon, beaconTotal]].filter(([, t]) => t.held > 0 || t.maturing > 0);
  if (!rows.length) return null;
  const amount = (v, unit) => ({ amount: fmtCoins(v, 4, unit) });
  return (
    <div className="ipp-wsum-lines wallet-inflight" role="status">
      {rows.map(([unit, t, all]) => (
        <React.Fragment key={unit}>
          {t.stuck > 0 && <div className="hint wsend-hint-warn">{tr('wallet.inFlight.stuck', amount(t.stuck, unit))}</div>}
          {t.sending > 0 && <div className="hint">{tr('wallet.inFlight.sending', amount(t.sending, unit))}</div>}
          {t.change > 0 && <div className="hint">{tr('wallet.inFlight.change', amount(t.change, unit))}</div>}
          {t.maturing > 0 && <div className="hint">{tr('wallet.inFlight.maturing', amount(t.maturing, unit))}</div>}
          {all != null && <div className="hint">{tr('wallet.inFlight.total', amount(all, unit))}</div>}
        </React.Fragment>
      ))}
    </div>
  );
}

function IppWalletSummary({ state, onNavigate }) {
  // R-48: in the desktop app escrows belong to the main account only; under another account the strip says so
  // instead of showing main's balances beside that account's coins.
  const selectedAcct = useSelectedAccount();
  const mainOnlyNote = IS_TAURI && selectedAcct !== 'main';
  const sentList = useSentList();
  const inFlight = fundsInFlight(sentList.sent, state?.utxos);
  const tips = React.useMemo(() => ippTipsFromState(state), [state]);
  const prepaid = useIppPrepaidBalances(state);
  const balances = prepaid.balances;
  const by = Object.fromEntries(IPP_UNITS.map(u => [u, { avail:0, held:0, ready:0 }]));
  balances.forEach(b => b.slots.forEach(sl => {
    const t = by[ippUnit(b.isBeacon)];
    if (sl.state === 'paid') return;
    if (sl.state === 'available') t.avail += sl.amount;
    else if (sl.state === 'recoverable') t.ready += sl.amount;
    else t.held += sl.amount;
  }));
  const fmt = (t, u) => `${t.toLocaleString(undefined, { maximumFractionDigits: 4 })} ${u}`;
  const parts = u => [by[u].avail && tr('wallet.prepaidAvailable', { amount: fmt(by[u].avail, u) }), by[u].held && tr('wallet.prepaidHeld', { amount: fmt(by[u].held, u) })]
    .filter(Boolean).join(' · ');
  const ready = IPP_UNITS.filter(u => by[u].ready).map(u => fmt(by[u].ready, u)).join(' + ');
  const hasPrepaid = IPP_UNITS.some(u => parts(u));
  return (
    <div className="ipp-wsum isw-summary" role="group" aria-label={tr('wallet.overview')}>
      <div className="ipp-wsum-cell ipp-wsum-spend">
        <div className="k-label">{tr('wallet.spendable')}</div>
        <div className="ipp-sum">{fmtCoins(state?.balance == null ? state?.balance : Math.max(0, state.balance - inFlight.shard.held - inFlight.shard.maturing), 4)}</div>
        <div className="hint">{tr('wallet.spendableHint')}</div>
        <InFlightLines flight={inFlight} total={state?.balance} beaconTotal={state?.beacon_balance} />
        <div className="ipp-sum wallet-beacon-sum">{fmtCoins(state?.beacon_balance == null ? state?.beacon_balance : Math.max(0, state.beacon_balance - inFlight.beacon.held - inFlight.beacon.maturing), 4, 'Beacon Coin')}</div>
      </div>
      <div className="ipp-wsum-cell ipp-wsum-prepaid">
        <div className="k-label">
          {tr('wallet.prepaid')}
          {prepaid.mode === 'mock' && <span className="pill acc ipp-mock-pill">{tr('app.mock')}</span>}
        </div>
        {mainOnlyNote
          ? <div className="hint">{tr('wallet.prepaidMain')}</div>
          : prepaid.loading
          ? <div className="hint" role="status">{tr('wallet.prepaidLoading')}</div>
          : hasPrepaid
            ? <div className="ipp-wsum-lines">{IPP_UNITS.filter(u => parts(u)).map(u => <div key={u} className="hint">{parts(u)}</div>)}</div>
            : <div className="hint">{tr('wallet.prepaidNone')}</div>}
      </div>
      <div className={`ipp-wsum-cell ipp-wsum-ready${ready ? '' : ' dim'}`}>
        <div className="k-label">{tr('wallet.recoverable')}</div>
        <div className={`ipp-sum${ready && !mainOnlyNote ? ' ok' : ''}`}>{mainOnlyNote ? '—' : (ready || '—')}</div>
        {ready && !mainOnlyNote && <div className="hint">{tr('wallet.recoverableHint')}</div>}
      </div>
      {onNavigate && (
        <button type="button" className="toolbtn ipp-wsum-go" onClick={() => onNavigate('providers')}>
          {tr('app.nav.providers')} <Icon name="arrow-right" size={12} />
        </button>
      )}
    </div>
  );
}
window.IppWalletSummary = IppWalletSummary;
// Held escrow payments → Payments-tab rows (live only; never invent mock merchants).
function ippLivePaymentsFromBalances(balances) {
  const out = [];
  for (const bal of balances || []) {
    for (const p of bal.payments || []) {
      const spent = p.state === 'spent';
      out.push({
        id: p.id,
        live: true,
        provider: null,
        providerName: bal.providerName,
        merchant: p.merchant ? shortHash(p.merchant, 8, 6) : null,
        isBeacon: bal.isBeacon,
        shardId: bal.shardId,
        tipHeight: bal.tipHeight ?? null,
        amount: p.amount,
        fee: p.fee,
        mode: 'crypto',
        category: 'Instant payment',
        windowEnd: p.windowEnd,
        settleBy: p.settleBy,
        providerStep: p.caseRef ? 'disputed' : (spent ? 'released' : p.state === 'unanswered' ? 'signed' : 'committed'),
        chainStep: spent ? 'confirmed' : null,
        txid: p.txid || null,
        caseRef: p.caseRef || null,
        escrowId: bal.id,
        heldState: p.state,
      });
    }
  }
  return out;
}

// Merchant inbox rows (GET /ipp/merchant/inbox) → Incoming-tab cards. Wire fields only.
function ippLiveIncomingFromInbox(rows, tips) {
  const out = [];
  for (const row of rows || []) {
    const c = row.commitment || {};
    const isBeacon = Number(c.chain_id) === 0;
    const shardId = row.shard_id != null
      ? row.shard_id
      : (isBeacon ? null : Math.max(0, Number(c.chain_id || 1) - 1));
    // The node's current tip; until it reports one, the tip verified at check time (never a default).
    const nodeTip = ippTip(tips, isBeacon, shardId);
    const tip = nodeTip ?? row.tip_at_check ?? null;
    const delivered = row.local_status === 'delivery_confirmed';
    const fiat = c.settlement === 'fiat' && c.fiat ? c.fiat : null;
    // What this wallet's nodes say about the payment: received | pending | spent_elsewhere | unknown.
    const chain = row.on_chain || { state: 'unknown' };
    const item = {
      id: row.payment_request_id,
      live: true,
      provider: null,
      providerName: shortHash(row.provider_pk_hex || '', 8, 6),
      providerUrl: row.provider_url || '',
      providerPkHex: row.provider_pk_hex || '',
      merchant: 'You',
      payer: shortHash(row.sender_pk_hex || '', 8, 6),
      isBeacon,
      shardId,
      tipHeight: tip,
      tipFromCheck: nodeTip == null && tip != null,
      amount: (Number(c.amount_atoms) || 0) / IPP_ATOMS,
      fee: (Number(c.fee_atoms) || 0) / IPP_ATOMS,
      mode: c.settlement === 'fiat' ? 'fiat' : 'crypto',
      fiatAmount: fiat
        ? `${fiat.currency} ${(Number(fiat.amount_minor) / 100).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
        : null,
      rate: fiat ? `${fiat.rate} (${fiat.rate_source})` : null,
      category: c.category || 'Instant payment',
      windowEnd: Number(c.window_end_height) || 0,
      settleBy: Number(c.settle_by_height) || 0,
      providerStep: delivered ? 'released' : 'committed',
      chainStep: delivered ? 'broadcast' : null,
      txid: delivered ? (row.delivery?.broadcast?.txid_hex || null) : null,
      order: row.payment_request_id,
      commitmentLive: c,
      onChain: chain.state,
    };
    // In a block without a delivery confirm: the provider released it at the window end.
    if (chain.state === 'received') {
      Object.assign(item, {
        providerStep: 'released', chainStep: chain.final ? 'confirmed' : 'in_block',
        paidHeight: chain.height, confirmations: chain.confirmations,
      });
    }
    out.push(item);
  }
  return out;
}

window.ippLiveBalance = ippLiveBalance;
window.ippLivePaymentsFromBalances = ippLivePaymentsFromBalances;
window.ippLiveIncomingFromInbox = ippLiveIncomingFromInbox;
window.ippSchemeLabel = ippSchemeLabel;
window.ippFlowLabel = ippFlowLabel;
window.ippEndpointSourceLabel = ippEndpointSourceLabel;
window.IPP_HELD_ALERT = IPP_HELD_ALERT;
window.useIppPrepaidBalances = useIppPrepaidBalances;

