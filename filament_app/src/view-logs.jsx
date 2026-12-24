// src/view-logs.jsx — structured log stream

function ViewLogs({ state, tick }) {
  const [filter, setFilter] = React.useState('all');
  const [search, setSearch] = React.useState('');
  const logs = useLogs(tick, state.logs || []);
  const FILTERS = ['all', 'INFO', 'WARN', 'ERROR'];

  const visible = logs.filter(l => {
    if (filter !== 'all' && l.level !== filter) return false;
    if (search && !l.msg.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  const levelColor = lvl =>
    lvl === 'ERROR' ? 'var(--bad)' :
    lvl === 'WARN'  ? 'var(--warn)' :
    lvl === 'DEBUG' ? 'var(--fg-5)' :
                      'var(--fg-3)';

  return (
    <Card
      title={tr('app.nav.logs')}
      right={
        <>
          <div className="sb-seg">
            {FILTERS.map(f => (
              <button key={f} type="button" className={filter === f ? 'active' : ''}
                      onClick={() => setFilter(f)}>
                {f === 'all' ? tr('log.all') : f}
              </button>
            ))}
          </div>
          <Pill kind="acc">{trn('log.lines', visible.length)}</Pill>
        </>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <div className="search-field">
          <Icon name="search" size={12} />
          <input
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder={tr('log.search')}
          />
        </div>

        {visible.length === 0 ? (
          <div className="empty-state" style={{ border: 'none', background: 'transparent' }}>{tr('log.none')}</div>
        ) : (
          <div className="log-rows" dir="ltr">
            {visible.map(l => (
              <div
                key={l.id}
                className="log-row"
                onDoubleClick={() => copyText(l.msg)}
                title={tr('log.copyHint')}
              >
                <span className="ts">
                  {new Date(l.ts).toLocaleTimeString(undefined, { hour12: false })}
                </span>
                <span className="lvl" style={{ color: levelColor(l.level) }}>{l.level}</span>
                <span className="msg">{l.msg}</span>
                <button
                  type="button"
                  className="log-copy-btn toolbtn"
                  onClick={e => { e.stopPropagation(); copyText(l.msg); }}
                >
                  {tr('common.copy')}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </Card>
  );
}
