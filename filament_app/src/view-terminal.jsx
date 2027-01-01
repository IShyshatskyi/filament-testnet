// view-terminal.jsx — payment-terminal full-screen QR mode
// TRUST LEVEL: read-only receive surface. It only creates a receive invoice
// and polls/subscribes for its state — no signing, no keys, no broadcast.

const TERMINAL_DEFAULT_EXPIRY = 144;

function terminalInvoiceStateLabel(raw) {
  if (!raw) return tr('term.state.waiting');
  if (raw === 'Confirmed') return tr('term.state.confirmed');
  if (raw.startsWith('Pending(')) {
    const m = raw.match(/^Pending\((\d+)\)$/);
    const n = m ? Number(m[1]) : 0;
    return n === 0 ? tr('term.state.inBlock') : trn('term.state.confirmations', n);
  }
  if (raw === 'PaymentSent') return tr('term.state.seen');
  if (raw === 'Expired') return tr('term.state.expired');
  if (raw === 'ReorgReverted') return tr('term.state.reorg');
  return tr('term.state.waiting');
}

function terminalInvoiceIsDone(raw) {
  return raw === 'Confirmed';
}

function terminalInvoiceIsExpired(raw) {
  return raw === 'Expired' || raw === 'Archived';
}

/** Parse PT-2 launch payload from Tauri emit or hash bootstrap. */
function parseTerminalLaunchConfig(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const amountAtoms = raw.amount_atoms ?? raw.amountAtoms;
  return {
    merchant:      raw.merchant || tr('term.merchant'),
    amount:        amountAtoms != null ? String(amountAtoms / 1e8) : (raw.amount || ''),
    memo:          raw.memo || '',
    shard_id:      raw.shard_id ?? raw.shardId ?? 0,
    expiry_blocks: String(raw.expiry_blocks ?? raw.expiryBlocks ?? TERMINAL_DEFAULT_EXPIRY),
    autoAdvance:   raw.auto_advance !== false && raw.autoAdvance !== false,
    address_hex:   raw.address || raw.address_hex || raw.addressHex || '',
    autoStart:     raw.auto_start === true || raw.autoStart === true,
  };
}

// Animated ring+tick "confirmed" mark — replaces the QR the instant payment
// lands, so the one moment that matters most (money received) reads as an
// unmistakable, satisfying event rather than a status-pill color change
// buried under a QR code nobody needs to look at anymore.
function TerminalConfirmMark() {
  return (
    <div className="terminal-confirm-mark" role="status" aria-live="polite">
      <svg viewBox="0 0 52 52" width="120" height="120" aria-hidden="true">
        <circle className="cm-ring" cx="26" cy="26" r="23" fill="none" strokeWidth="3" />
        <path className="cm-tick" d="M15 27l8 8 15-16" fill="none" strokeWidth="4"
              strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </div>
  );
}

/** Full-screen QR display for POS / unattended receive (PT-1 / PD-12b subset). */
function TerminalMode({ state, toast, config, onExit, onNewSale, saleCount }) {
  const inv = window.filamentInvoice;
  const [b64Id, setB64Id]       = React.useState(null);
  const [uri, setUri]           = React.useState(null);
  const [invoiceState, setInvoiceState] = React.useState('');
  const [phase, setPhase]       = React.useState('creating'); // creating | awaiting | success | expired
  const [autoAdvance, setAutoAdvance] = React.useState(config.autoAdvance !== false);
  const [showSettings, setShowSettings] = React.useState(false);
  const connected = state._backendConnected;

  const recipientHex = config.address_hex || state.address;

  const lock = useTerminalOperatorLock({
    merchant: config.merchant,
    onExit,
    enabled: true,
  });

  const openSettings = () => setShowSettings(s => !s);
  const guardedSettings = () => lock.requestSettings(openSettings);

  // The effect below creates an invoice whenever `createInvoice` changes, so it must depend only on the values
  // the invoice is made of, never on the `config` object: the parent builds a new one on every render, which
  // made the terminal replace the invoice (and the QR the customer is scanning) over and over.
  const createInvoice = React.useCallback(async () => {
    if (!inv || !recipientHex) return;
    setPhase('creating');
    setInvoiceState('');
    setB64Id(null);
    setUri(null);
    try {
      const id = await inv.createInvoice({
        recipient_hex: recipientHex,
        amount_atoms:  config.amount_atoms,
        shard_id:      config.shard_id,
        memo:          config.memo,
        expiry_blocks: config.expiry_blocks || TERMINAL_DEFAULT_EXPIRY,
      });
      if (!id) {
        toast(tr('inv.createFailed'), 'bad');
        setPhase('expired');
        return;
      }
      const qrUri = await inv.getInvoiceQr(id);
      setB64Id(id);
      setUri(qrUri || null);
      setPhase('awaiting');
    } catch (e) {
      toast(tr('term.error', { error: trServer(e.message) }), 'bad');
      setPhase('expired');
    }
  }, [inv, recipientHex, config.amount_atoms, config.shard_id, config.memo, config.expiry_blocks, toast]);

  React.useEffect(() => { createInvoice(); }, [createInvoice]);

  // FUD-5: prefer live SSE (HTTP) for pending → confirmed / reorg; poll as
  // Tauri fallback (no EventSource) and as a slow HTTP backup.
  React.useEffect(() => {
    if (!b64Id || !inv) return;

    let cancelled = false;
    const applyState = (st) => {
      if (cancelled || !st) return;
      setInvoiceState(st);
      if (terminalInvoiceIsDone(st)) setPhase('success');
      else if (terminalInvoiceIsExpired(st)) setPhase('expired');
      else if (st === 'ReorgReverted' || st.startsWith('Pending(') || st === 'PaymentSent') {
        setPhase('awaiting');
      }
    };

    const refresh = async () => {
      const detail = await inv.getInvoice(b64Id).catch(() => null);
      if (cancelled || !detail) return;
      applyState(detail.state || '');
    };

    const onInclusion = (d) => {
      if (cancelled) return;
      if (d.invoice_id && d.invoice_id !== b64Id) return;
      if (d.state === 'confirmed') { applyState('Confirmed'); return; }
      if (d.state === 'pending') { applyState('Pending(0)'); return; }
      refresh();
    };
    const onRevert = (d) => {
      if (cancelled) return;
      if (d.invoice_id && d.invoice_id !== b64Id) return;
      applyState('ReorgReverted');
      refresh();
    };

    const offInc = window.filamentEvents?.on?.('tx_inclusion', onInclusion) || (() => {});
    const offRev = window.filamentEvents?.on?.('tx_revert', onRevert) || (() => {});

    refresh();
    const sseLive = !!(window.FILAMENT_API_URL && !window.__TAURI__);
    const timer = setInterval(refresh, sseLive ? 15000 : 3000);

    return () => {
      cancelled = true;
      clearInterval(timer);
      offInc();
      offRev();
    };
  }, [b64Id, inv]);

  React.useEffect(() => {
    if (phase !== 'success' || !autoAdvance) return;
    const t = setTimeout(() => {
      onNewSale?.();
      createInvoice();
    }, 3000);
    return () => clearTimeout(t);
  }, [phase, autoAdvance, createInvoice, onNewSale]);

  const amountDisplay = (config.amount_atoms / 1e8).toFixed(4);
  const statusText = terminalInvoiceStateLabel(invoiceState);
  const tone = phase === 'success' ? 'ok'
    : phase === 'expired' ? 'bad'
    : connected ? 'acc' : 'warn';

  return (
    <div className={`terminal-mode tone-${tone}`} onPointerDown={lock.bumpActivity}>
      {lock.idleOverlay}
      {lock.pinOverlay}

      <div className="terminal-mode-inner">
        <header className="terminal-mode-header">
          <div>
            <div className="terminal-merchant" dir="auto">{config.merchant || 'HCRN'}</div>
            <div className="terminal-subtitle">{tr('term.present')}</div>
          </div>
          <div className="terminal-head-actions">
            {saleCount > 0 && (
              <span className="terminal-sale-count" title={tr('term.salesHint')}>
                {trn('term.sales', saleCount)}
              </span>
            )}
            <button type="button" className="toolbtn" onClick={guardedSettings} title={tr('term.settingsHint')}>
              <Icon name="settings" size={14}/> {tr('app.nav.settings')}</button>
            <button type="button" className="toolbtn" onClick={lock.requestExit} title={tr('term.exitHint')}>
              <Icon name="close" size={14}/> {tr('term.exit')}</button>
          </div>
        </header>

        {!connected && (
          <div className="terminal-offline-banner">
            <span className="pulse-dot" aria-hidden="true" />{tr('term.offline')}</div>
        )}

        {showSettings && (
          <div className="terminal-settings-drawer">
            <label className="terminal-auto-label">
              <input
                type="checkbox"
                checked={autoAdvance}
                onChange={e => setAutoAdvance(e.target.checked)}
              />
              {tr('term.autoAdvance')}
            </label>
            <button type="button" className="toolbtn danger"
              onClick={() => { terminalPinClear(); toast(tr('term.pin.cleared'), 'ok'); }}>{tr('term.pin.clear')}</button>
          </div>
        )}

        <div className="terminal-qr-stage">
          {phase === 'creating' && (
            <div className="terminal-status-pill">{tr('term.creating')}</div>
          )}

          {phase === 'success' ? (
            <TerminalConfirmMark />
          ) : b64Id && phase !== 'creating' ? (
            <div className="terminal-qr-wrap">
              <InvoiceQr b64Id={b64Id} size={Math.min(320, window.innerWidth - 80)} />
            </div>
          ) : null}

          <div className="terminal-amount" dir="ltr">{amountDisplay} Shard Coin</div>
          {config.memo && <div className="terminal-memo" dir="auto">{config.memo}</div>}

          <div className={`terminal-status-pill ${tone}`} role="status" aria-live="polite">
            <span className="dot" aria-hidden="true" />
            {phase === 'success' ? terminalInvoiceStateLabel('Confirmed')
              : phase === 'expired' ? terminalInvoiceStateLabel('Expired')
              : statusText}
          </div>

          {phase === 'success' && autoAdvance && (
            <div className="terminal-hint">{tr('term.nextIn')}</div>
          )}

          {uri && phase === 'awaiting' && (
            <NfcPublishPanel uri={uri} toast={toast} />
          )}
        </div>

        <footer className="terminal-mode-footer">
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="toolbtn" onClick={createInvoice}>
              <Icon name="refresh" size={12}/> {tr('term.newQr')}</button>
            {phase === 'success' && !autoAdvance && (
              <button type="button" className="toolbtn primary" onClick={() => { onNewSale?.(); createInvoice(); }}>{tr('term.next')}</button>
            )}
          </div>
          <span className="terminal-foot-note dim">
            {tr('term.foot', { shard: shardLabel(config.shard_id), n: config.expiry_blocks })}
          </span>
        </footer>
      </div>
    </div>
  );
}

function ViewTerminal({ state, toast, launchConfig }) {
  const parsedLaunch = React.useMemo(() => parseTerminalLaunchConfig(launchConfig), [launchConfig]);
  const [active, setActive] = React.useState(false);
  const [needsPinSetup, setNeedsPinSetup] = React.useState(false);
  const [form, setForm] = React.useState(() => ({
    merchant: parsedLaunch?.merchant || tr('term.merchant'),
    amount: parsedLaunch?.amount || '',
    memo: parsedLaunch?.memo || '',
    shard_id: parsedLaunch?.shard_id ?? 0,
    expiry_blocks: parsedLaunch?.expiry_blocks || String(TERMINAL_DEFAULT_EXPIRY),
    autoAdvance: parsedLaunch?.autoAdvance !== false,
    address_hex: parsedLaunch?.address_hex || '',
  }));
  const [saleCount, setSaleCount] = React.useState(0);
  // Stable identities: the auto-advance timer in TerminalMode restarts whenever `onNewSale` changes.
  const onNewSale = React.useCallback(() => setSaleCount(n => n + 1), []);
  const onExit = React.useCallback(() => setActive(false), []);

  const shards = (state.chains || []).filter(c => !c.is_beacon);

  React.useEffect(() => {
    if (!parsedLaunch) return;
    setForm(f => ({
      ...f,
      merchant: parsedLaunch.merchant || f.merchant,
      amount: parsedLaunch.amount || f.amount,
      memo: parsedLaunch.memo || f.memo,
      shard_id: parsedLaunch.shard_id ?? f.shard_id,
      expiry_blocks: parsedLaunch.expiry_blocks || f.expiry_blocks,
      autoAdvance: parsedLaunch.autoAdvance !== false,
      address_hex: parsedLaunch.address_hex || f.address_hex,
    }));
    if (parsedLaunch.autoStart) {
      if (!terminalPinIsSet()) setNeedsPinSetup(true);
      else setActive(true);
    }
  }, [parsedLaunch]);

  const startTerminal = (e) => {
    if (e) e.preventDefault();
    const atoms = Math.round(parseFloat(form.amount || '0') * 1e8);
    if (!atoms || atoms <= 0) {
      toast(tr('term.badAmount'), 'bad');
      return;
    }
    const recv = form.address_hex || state.address;
    if (!recv) {
      toast(tr('term.noAddress'), 'bad');
      return;
    }
    if (!terminalPinIsSet()) {
      setNeedsPinSetup(true);
      return;
    }
    setActive(true);
  };

  const terminalConfig = {
    merchant:      form.merchant,
    amount_atoms:  Math.round(parseFloat(form.amount || '0') * 1e8),
    shard_id:      parseInt(form.shard_id, 10) || 0,
    memo:          form.memo,
    expiry_blocks: parseInt(form.expiry_blocks, 10) || TERMINAL_DEFAULT_EXPIRY,
    autoAdvance:   form.autoAdvance,
    address_hex:   form.address_hex || state.address || '',
  };

  return (
    <>
      {needsPinSetup && !active && (
        <TerminalPinSetup
          title={tr('term.pin.first')}
          onDone={() => { setNeedsPinSetup(false); setActive(true); }}
        />
      )}

      {!active && !needsPinSetup && (
        <div className="terminal-setup">
          <Card title={tr('term.title')} right={<Pill kind="acc">{tr('term.pill')}</Pill>}>
            <p style={{ margin: '0 0 14px', fontSize: 13, color: 'var(--fg-3)', lineHeight: 1.5 }}>{tr('term.intro')}</p>
            <form onSubmit={startTerminal} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="field">
                <label>{tr('term.setup.merchant')}</label>
                <input dir="auto" value={form.merchant} onChange={e => setForm(f => ({ ...f, merchant: e.target.value }))} />
              </div>
              <div className="field-grid">
                <div className="field">
                  <label>{tr('term.setup.amount')}</label>
                  <input type="number" min="0" step="0.0001" required className="mono"
                    value={form.amount} onChange={e => setForm(f => ({ ...f, amount: e.target.value }))} />
                </div>
                <div className="field">
                  <label>{tr('term.setup.shard')}</label>
                  <select value={form.shard_id} onChange={e => setForm(f => ({ ...f, shard_id: e.target.value }))}>
                    {shards.length ? shards.map(c => (
                      <option key={c.chain_id} value={c.chain_id - 1}>{chainLabel(c.is_beacon, c.chain_id - 1)}</option>
                    )) : <option value="0">{shardLabel(0)}</option>}
                  </select>
                </div>
              </div>
              <div className="field">
                <label>{tr('term.setup.address')}</label>
                <input placeholder={tr('term.setup.addressPlaceholder')} className="mono"
                  value={form.address_hex}
                  onChange={e => setForm(f => ({ ...f, address_hex: e.target.value.trim() }))}
                  style={{ fontSize: 11 }} />
              </div>
              <div className="field">
                <label>{tr('term.setup.memo')}</label>
                <input placeholder={tr('term.setup.memoPlaceholder')}
                  dir="auto" value={form.memo} onChange={e => setForm(f => ({ ...f, memo: e.target.value }))} />
              </div>
              <div className="field">
                <label>{tr('inv.expires')}</label>
                <input type="number" min="1" className="mono"
                  value={form.expiry_blocks} onChange={e => setForm(f => ({ ...f, expiry_blocks: e.target.value }))} />
                <span className="hint">{tr('term.setup.expiryHint', { n: TERMINAL_DEFAULT_EXPIRY })}</span>
              </div>
              <label className="check-row">
                <input type="checkbox" checked={form.autoAdvance}
                  onChange={e => setForm(f => ({ ...f, autoAdvance: e.target.checked }))} />
                {tr('term.setup.autoAdvance')}
              </label>
              <button type="submit" className="btn-primary" style={{ justifyContent: 'center', height: 36 }}>
                <Icon name="wallet" size={13}/> {tr('term.setup.open')}</button>
            </form>
          </Card>
          <div className="terminal-setup-foot">
            <span className="dim">{tr('term.setup.foot')}</span>
            {saleCount > 0 && (
              <span>{trn('term.salesSession', saleCount)}</span>
            )}
          </div>
        </div>
      )}

      {active && (
        <TerminalMode
          state={state}
          toast={toast}
          config={terminalConfig}
          saleCount={saleCount}
          onExit={onExit}
          onNewSale={onNewSale}
        />
      )}
    </>
  );
}
