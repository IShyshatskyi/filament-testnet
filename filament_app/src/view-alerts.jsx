// src/view-alerts.jsx — notification center

function ViewAlerts({ state }) {
  const [filter, setFilter] = React.useState('all');
  const [account, setAccount] = React.useState('all');
  const { items: accounts } = useAccounts();
  const known = (accounts || []).filter(a => !isEmptyAddress(a.address));
  const nameOf = address => { const a = known.find(k => k.address === address); return a ? acctLabel(a) : address.slice(0, 8) + '…'; };
  const [dismissed, setDismissed] = React.useState(new Set());
  const alerts = alertsForAccount(state.alerts, account).filter(a => !dismissed.has(a.id));
  const visible = alerts.filter(a => filter === 'all' || a.severity === filter);

  const dismiss    = id => setDismissed(prev => new Set([...prev, id]));
  const dismissAll = () => setDismissed(prev => new Set([...prev, ...alerts.map(a => a.id)]));

  const severityKind = s => s === 'CRITICAL' ? 'bad' : s === 'WARN' ? 'warn' : 'acc';
  const FILTERS = ['all', 'CRITICAL', 'WARN', 'INFO'];

  return (
    <Card
      title={tr('app.nav.alerts')}
      right={
        <>
          {known.length > 0 && (
            <label className="acct-switch">
              <Icon name="wallet" size={12} />
              <select value={account} aria-label={tr('alert.account')} onChange={e => setAccount(e.target.value)}>
                <option value="all">{tr('alert.allAccounts')}</option>
                {known.map(a => <option key={a.id} value={a.address}>{acctLabel(a)}</option>)}
              </select>
            </label>
          )}
          <div className="sb-seg">
            {FILTERS.map(f => (
              <button key={f} type="button" className={filter === f ? 'active' : ''}
                      onClick={() => setFilter(f)}>
                {f === 'all' ? tr('alert.all') : tr(`alert.sev.${f}`)}
              </button>
            ))}
          </div>
          <Pill kind={visible.length > 0 ? 'warn' : 'ok'}>{tr('alert.shown', { n: visible.length })}</Pill>
          {alerts.length > 0 && (
            <button type="button" className="toolbtn" onClick={dismissAll}>{tr('alert.dismissAll')}</button>
          )}
        </>
      }
    >
      {visible.length === 0 ? (
        <div style={{ padding: 32, textAlign: 'center', color: 'var(--fg-4)', fontSize: 12 }}>{tr('alert.none')}</div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {visible.map(a => {
            const noticeClass =
              a.severity === 'CRITICAL' ? 'notice bad' :
              a.severity === 'WARN'     ? 'notice warn' : 'notice';
            const iconBg =
              a.severity === 'CRITICAL' ? 'var(--bad-soft)' :
              a.severity === 'WARN'     ? 'var(--warn-soft)' : 'var(--accent-soft)';
            const iconColor =
              a.severity === 'CRITICAL' ? 'var(--bad)' :
              a.severity === 'WARN'     ? 'var(--warn)' : 'var(--accent)';
            const infoStyle =
              a.severity === 'INFO'
                ? { background: 'var(--bg-3)', border: '1px solid var(--line-2)' }
                : undefined;
            return (
              <div key={a.id} className={noticeClass} role="status" style={infoStyle}>
                <div className="n-icon" style={{ background: iconBg, color: iconColor }}>
                  <Icon name="alert" size={16} />
                </div>
                <div className="n-body">
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <Pill kind={severityKind(a.severity)}>{knownWord(`alert.sev.${a.severity}`, a.severity)}</Pill>
                    <span style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--fg-1)' }}>
                      <span dir="auto">{trServer(a.title)}</span>
                    </span>
                  </div>
                  <div className="n-text"><span dir="auto">{trServer(a.body)}</span></div>
                  <div style={{ fontSize: 10.5, color: 'var(--fg-5)', marginTop: 2 }}>
                    {knownWord(`alert.cat.${a.category || 'system'}`, a.category)} ·{' '}
                    {new Date(a.ts_ms).toLocaleTimeString()}
                    {a.account && <> · <span dir="auto" title={a.account}>{nameOf(a.account)}</span></>}
                    {a.view_hint && (
                      <>
                        {' · '}
                        <span style={{ color: 'var(--accent)' }}>{i18nDir() === 'rtl' ? '←' : '→'} {`app.nav.${a.view_hint}` in I18N_CATALOGS.en ? tr(`app.nav.${a.view_hint}`) : a.view_hint}</span>
                      </>
                    )}
                  </div>
                </div>
                <div className="n-actions">
                  <button type="button" className="n-close" onClick={() => dismiss(a.id)}
                          aria-label={tr('alert.dismiss')}>
                    <Icon name="close" size={14} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}
