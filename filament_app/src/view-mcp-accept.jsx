// src/view-mcp-accept.jsx — A1 M4 acceptance modal (versioned agreement)

function McpAcceptModal({ request, onClose, toast }) {
  const [busy, setBusy] = React.useState(false);
  const [agreement, setAgreement] = React.useState(null);

  React.useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        if (window.__TAURI__?.core?.invoke) {
          const a = await window.__TAURI__.core.invoke('mcp_get_agreement');
          if (!cancelled) setAgreement(a);
        }
      } catch (e) {
        if (!cancelled) toast(String(e), 'err');
      }
    })();
    return () => { cancelled = true; };
  }, [request, toast]);

  if (!request) return null;

  const heavy = !!request.heavy;
  const client = request.client || tr('trust.unknown');

  async function accept() {
    setBusy(true);
    try {
      await window.__TAURI__.core.invoke('mcp_accept_client', { client });
      toast(tr('mcp.allowed', { client }), 'ok');
      onClose();
    } catch (e) {
      toast(String(e), 'err');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={tr('mcp.dialog')}
      style={{
        position: 'fixed', inset: 0, zIndex: 80,
        background: 'rgba(0,0,0,0.45)', display: 'flex',
        alignItems: 'center', justifyContent: 'center', padding: 16,
      }}
    >
      <div style={{
        maxWidth: 520, maxHeight: '85vh', overflow: 'auto',
        background: 'var(--bg-1, #fff)', color: 'var(--fg-1)',
        borderRadius: 12, padding: '18px 20px',
        boxShadow: '0 12px 40px rgba(0,0,0,0.25)', width: '100%',
      }}>
        <h2 style={{ marginTop: 0 }}>
          {heavy ? ((currentLocale() === 'en' && agreement?.title) || tr('mcp.agreementTitle')) : tr('mcp.allowTitle')}
        </h2>
        <p className="muted" style={{ fontSize: 12.5 }}>
          {trRich('mcp.client', { client })}
          {request.agreement_id ? <> · {request.agreement_id}</> : null}
        </p>
        {heavy && agreement?.body ? (
          <>
          {currentLocale() !== 'en' && <p className="muted" style={{ fontSize: 12.5 }}>{tr('mcp.englishOnly')}</p>}
          <pre lang="en" dir="ltr" style={{
            whiteSpace: 'pre-wrap', fontSize: 11.5, lineHeight: 1.45,
            background: 'var(--bg-2)', padding: 12, borderRadius: 8,
            maxHeight: 280, overflow: 'auto', fontFamily: 'var(--font-mono)',
          }}>{agreement.body}</pre>
          </>
        ) : (
          <p style={{ fontSize: 13, lineHeight: 1.5 }}>
            {tr('mcp.outside')}
          </p>
        )}
        <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', marginTop: 14 }}>
          <button type="button" className="toolbtn" disabled={busy} onClick={onClose}>{tr('mcp.deny')}</button>
          <button type="button" className="toolbtn primary" disabled={busy} onClick={accept}>
            {busy ? '…' : tr('mcp.accept')}
          </button>
        </div>
      </div>
    </div>
  );
}
