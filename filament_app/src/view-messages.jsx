// src/view-messages.jsx — F2F-4 Messages tab (inbox + identity)
// Uses window.filamentF2f.f2fGetMessages / f2fGetPubkey / _onF2fEvent.

const MSG_TYPE_META = {
  invoice_request: { kind: 'acc' },
  payment_proof:   { kind: 'ok' },
  payment_ack:     { kind: 'ok' },
  invoice_cancel:  { kind: 'warn' },
  reject:          { kind: 'bad' },
};

function relativeTime(ms) {
  if (!ms) return '—';
  const diff = Date.now() - ms;
  if (diff < 60_000) return tr('msg.time.now');
  if (diff < 3_600_000) return tr('msg.time.minutes', { n: Math.floor(diff / 60_000) });
  if (diff < 86_400_000) return tr('msg.time.hours', { n: Math.floor(diff / 3_600_000) });
  return new Date(ms).toLocaleDateString();
}

function summarizeMsg(msg) {
  const raw = msg.raw || {};
  switch (msg.msg_type) {
    case 'invoice_request': {
      const atoms = typeof raw.amount_atoms === 'number' ? raw.amount_atoms : null;
      const shard = tr('common.shard', { n: typeof raw.shard_id === 'number' ? raw.shard_id + 1 : '?' });
      return atoms != null
        ? `${fmtCoins(atoms / 1e8, 8)} (${shard})`
        : tr('msg.invoiceDetails');
    }
    case 'payment_proof':
      return typeof raw.txid === 'string' ? `${tr('sent.txid')}: ${raw.txid.slice(0, 12)}…` : tr('msg.paymentSubmitted');
    case 'payment_ack':
      return tr('msg.paymentAcknowledged');
    case 'invoice_cancel':
      return typeof raw.reason === 'string' ? tr('msg.reason', { reason: raw.reason }) : tr('msg.invoiceCancelled');
    case 'reject':
      return (typeof raw.description === 'string' && raw.description) ||
             (typeof raw.reason === 'string' && raw.reason) ||
             tr('msg.rejected');
    default:
      return '';
  }
}

function InboxItem({ msg }) {
  const [open, setOpen] = React.useState(false);
  const known = MSG_TYPE_META[msg.msg_type];
  const meta = { kind: known ? known.kind : 'acc', label: known ? tr(`msg.type.${msg.msg_type}`) : msg.msg_type };
  return (
    <div className="msg-item">
      <button type="button" className="msg-head" onClick={() => setOpen(o => !o)}
              aria-expanded={open}>
        <span className="msg-icon">
          <Icon name={meta.kind === 'bad' || meta.kind === 'warn' ? 'alert' : 'receive'} size={14} />
        </span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 2, flexWrap: 'wrap' }}>
            <Pill kind={meta.kind}>{meta.label}</Pill>
            <span className="mono dim" style={{ fontSize: 11 }}>
              {shortHash(msg.from_address || '', 8, 8)}
            </span>
          </div>
          <div style={{
            fontSize: 12, color: 'var(--fg-3)',
            overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
          }}>
            {summarizeMsg(msg)}
          </div>
        </div>
        <span className="dim" style={{ fontSize: 11, flexShrink: 0 }}>
          {relativeTime(msg.received_ms)}
        </span>
        <Icon name={open ? 'arrow-up' : 'arrow-down'} size={12} />
      </button>
      {open && (
        <div className="msg-body">
          <div style={{ marginBottom: 8, fontSize: 11, color: 'var(--fg-4)' }}>
            {tr('msg.from')}{' '}
            <code className="mono" style={{ color: 'var(--fg-2)', wordBreak: 'break-all' }}>
              {msg.from_address || '—'}
            </code>
          </div>
          <pre dir="ltr">{JSON.stringify(msg.raw ?? msg, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}

function IdentityPanel() {
  const [pubkey, setPubkey] = React.useState(null);
  const [copied, setCopied] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [err, setErr] = React.useState(null);

  React.useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const r = await window.filamentF2f.f2fGetPubkey();
        if (!cancelled) setPubkey(r?.pubkey || null);
      } catch (e) {
        if (!cancelled) setErr(String(e?.message || e));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, []);

  const copy = async () => {
    if (!pubkey) return;
    try {
      await navigator.clipboard.writeText(pubkey);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch (_) { /* ignore */ }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
        <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--fg-1)' }}>
          {tr('msg.key.title')}
        </span>
        <span className="mono dim" style={{ fontSize: 10.5 }}>{tr('msg.key.kind')}</span>
      </div>
      <p style={{ margin: 0, fontSize: 11.5, color: 'var(--fg-3)', lineHeight: 1.55 }}>
        {tr('msg.key.text')}
      </p>
      {err && (
        <div className="notice bad">
          <div className="n-icon"><Icon name="alert" size={16} /></div>
          <div className="n-body"><div className="n-text">{trServer(err)}</div></div>
        </div>
      )}
      {loading ? (
        <div style={{ fontSize: 12, color: 'var(--fg-4)' }}>{tr('common.loading')}</div>
      ) : pubkey ? (
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
          <code className="mono" style={{
            flex: 1, minWidth: 0, fontSize: 10.5, color: 'var(--fg-1)',
            background: 'var(--bg-1)', border: '1px solid var(--line-2)',
            borderRadius: 'var(--r-1)', padding: '8px 10px', wordBreak: 'break-all',
            lineHeight: 1.5,
          }}>
            {pubkey}
          </code>
          <button type="button" className="toolbtn primary" onClick={copy} style={{ flexShrink: 0 }}>
            <Icon name={copied ? 'check' : 'copy'} size={12} />
            {copied ? tr('common.copied') : tr('common.copy')}
          </button>
        </div>
      ) : (
        <div style={{ fontSize: 12, color: 'var(--fg-4)' }}>
          {tr('msg.key.unavailable')}
        </div>
      )}
    </div>
  );
}

function ViewMessages() {
  const [tab, setTab] = React.useState('inbox');
  const [messages, setMessages] = React.useState([]);
  const [loading, setLoading] = React.useState(true);
  const [err, setErr] = React.useState(null);

  const reload = React.useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const r = await window.filamentF2f.f2fGetMessages();
      setMessages(r?.messages || []);
    } catch (e) {
      setErr(String(e?.message || e));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    reload();
    const onEvent = () => { reload(); };
    if (window.filamentF2f?._onF2fEvent) {
      window.filamentF2f._onF2fEvent(onEvent);
      return () => window.filamentF2f._offF2fEvent?.(onEvent);
    }
    return undefined;
  }, [reload]);

  return (
    <div className="stack">
      <Card
        title={tr('msg.title')}
        right={
          <>
            <div className="sb-seg" role="tablist" aria-label={tr('app.nav.messages')}>
              <button type="button" role="tab" aria-selected={tab === 'inbox'}
                      className={tab === 'inbox' ? 'active' : ''}
                      onClick={() => setTab('inbox')}>
                {tr('msg.inbox')}{messages.length > 0 ? ` (${messages.length})` : ''}
              </button>
              <button type="button" role="tab" aria-selected={tab === 'identity'}
                      className={tab === 'identity' ? 'active' : ''}
                      onClick={() => setTab('identity')}>
                {tr('msg.identity')}
              </button>
            </div>
            {tab === 'inbox' && (
              <button type="button" className="toolbtn" onClick={reload} disabled={loading}
                      aria-label={tr('msg.refresh')}>
                <Icon name="refresh" size={12} />
                {tr('msg.refresh')}
              </button>
            )}
          </>
        }
      >
        {tab === 'identity' ? (
          <IdentityPanel />
        ) : (
          <>
            {err && (
              <div className="notice bad" style={{ marginBottom: 10 }}>
                <div className="n-icon"><Icon name="alert" size={16} /></div>
                <div className="n-body"><div className="n-text">{trServer(err)}</div></div>
              </div>
            )}
            {loading && messages.length === 0 ? (
              <div style={{ padding: 24, color: 'var(--fg-4)', fontSize: 12, textAlign: 'center' }}>
                {tr('common.loading')}
              </div>
            ) : messages.length === 0 ? (
              <div className="empty-state">
                {tr('msg.none')}
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {messages.map((m, i) => (
                  <InboxItem key={`${m.msg_type}-${m.received_ms}-${i}`} msg={m} />
                ))}
              </div>
            )}
          </>
        )}
      </Card>
    </div>
  );
}
