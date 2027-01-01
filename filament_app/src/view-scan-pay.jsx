// view-scan-pay.jsx — standalone Scan to Pay entry: scan or paste, preview, then WalletSend.

function ScanPayKvRow({ label, value, mono }) {
  return (
    <div className="kv-row">
      <span className="kv-label">{label}</span>
      <span className={'kv-value' + (mono ? ' mono' : '')}>{value}</span>
    </div>
  );
}

function ViewScanPay({ state, toast }) {
  const [paste,   setPaste]   = React.useState('');
  const [parsed,  setParsed]  = React.useState(null);
  const [scanNo,  setScanNo]  = React.useState(0);     // each scan starts a fresh Send form: nothing of the previous payment stays
  const [error,   setError]   = React.useState(null);
  const [busy,    setBusy]    = React.useState(false);

  const loadText = async (text) => {
    setBusy(true);
    setError(null);
    const result = await parseScannedPaymentText(text);
    setBusy(false);
    if (result?.to) {
      setParsed(result);
      setScanNo(n => n + 1);
      setPaste(text || '');
      toast(tr('scan.loaded'), 'ok');
    } else {
      setParsed(null);
      setError(true);
      toast(tr('scan.unrecognized'), 'bad');
    }
  };

  const clear = () => {
    setParsed(null);
    setPaste('');
    setError(null);
  };

  React.useEffect(() => {
    const pending = window.__filamentNfcAutoload;
    if (!pending) return;
    delete window.__filamentNfcAutoload;
    loadText(pending);
  }, []);

  const amountSha = parsed?.amount_atoms
    ? atomsToCoinsText(parsed.amount_atoms)
    : '';

  return (
    <div className="stack" style={{ maxWidth: 560 }}>
      <Card title={tr('app.nav.scanpay')} right={<Pill kind="acc">{tr('scan.intake')}</Pill>}>
        <p style={{ margin: '0 0 14px', fontSize: 13, color: 'var(--fg-3)', lineHeight: 1.5 }}>
          {trRich('scan.intro', { scheme: 'hcrn:' })}
        </p>

        <div className="scan-actions">
          <QRScanButton large onScan={loadText} />
          <NfcReadButton large onRead={loadText} disabled={busy} />
        </div>

        <div style={{ marginTop: 14 }}>
          <label className="field-label" style={{ display: 'block', marginBottom: 6 }}>
            {tr('scan.pasteLabel')}
          </label>
          <textarea
            className="scan-paste mono"
            value={paste}
            onChange={e => setPaste(e.target.value)}
            placeholder={tr('scan.pastePlaceholder', { example: 'hcrn:?addr=…&amount=…' })}
            rows={3}
            spellCheck={false}
          />
        </div>

        <div className="scan-actions" style={{ marginTop: 10 }}>
          <button
            type="button"
            className="btn-primary"
            onClick={() => loadText(paste)}
            disabled={busy || !paste.trim()}
          >
            {busy ? tr('scan.reading') : <><Icon name="search" size={12} /> {tr('scan.read')}</>}
          </button>
          {(parsed || paste || error) && (
            <button type="button" className="toolbtn" onClick={clear}>{tr('scan.clear')}</button>
          )}
        </div>

        {error && (
          <div className="notice bad" style={{ marginTop: 14 }}>
            <div className="n-icon"><Icon name="alert" size={16} /></div>
            <div className="n-body">
              <div className="n-title">{tr('scan.unrecognized')}</div>
              <div className="n-text">
                {trRich('scan.expected', { scheme: 'hcrn:' })}
              </div>
            </div>
          </div>
        )}

        {!parsed && !error && (
          <div className="empty-state" style={{ marginTop: 16 }}>
            {tr('scan.empty')}
          </div>
        )}
      </Card>

      {parsed && (
        <Card title={tr('scan.preview')} right={<Pill kind="ok">{tr('scan.parsed')}</Pill>}>
          <div className="kv-grid">
            <ScanPayKvRow
              label={tr('scan.recipient')}
              mono
              value={parsed.to}
            />
            <ScanPayKvRow
              label={tr('wallet.col.amount')}
              mono
              value={
                parsed.amount_atoms > 0
                  ? <span style={{ color: 'var(--fg-1)', fontWeight: 600 }}>{`${amountSha} Shard Coin`}</span>
                  : <span className="dim">{tr('scan.addressOnly')}</span>
              }
            />
            <ScanPayKvRow
              label={tr('wallet.col.shard')}
              value={shardLabel(parsed.shard_id ?? 0)}
            />
            <ScanPayKvRow
              label={tr('scan.memo')}
              value={
                parsed.memo
                  ? <span dir="auto" style={{ color: 'var(--fg-2)' }}>{parsed.memo}</span>
                  : <span className="dim">—</span>
              }
            />
          </div>
        </Card>
      )}

      {parsed && (
        <IppScanPayOffer
          key={paste}
          state={state}
          shardId={parsed.shard_id ?? 0}
          amount={parsed.amount_atoms > 0 ? parsed.amount_atoms / 1e8 : 0}
          merchantTo={parsed.to}
          requestId={parsed.invoice_id || ''}
          toast={toast}
        />
      )}

      {parsed && (
        <WalletSend
          key={scanNo}
          state={state}
          toast={toast}
          initialTo={parsed.to}
          initialAmount={amountSha}
          initialShardId={String(parsed.shard_id ?? 0)}
          initialInvoiceId={parsed.invoice_id || ''}
          initialF2fKey={parsed.f2f_pubkey_hex || ''}
        />
      )}
    </div>
  );
}
