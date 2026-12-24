// src/view-peers.jsx — connected full nodes, add/remove peers

function ViewPeers({ state, toast }) {
  const [newAddr, setNewAddr] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const peers = state.peers || [];
  const trust = state.peer_trust;
  const enriched = enrichPeersFromTrust(peers, trust?.peers);

  const addPeer = async () => {
    if (!newAddr.includes(':')) { toast(tr('peer.enterAddr'), 'warn'); return; }
    setBusy(true);
    try {
      const ok = await window.filamentPeers.addPeer(newAddr.trim());
      if (ok) {
        toast(tr('peer.connecting', { addr: newAddr.trim() }), 'ok');
        setNewAddr('');
      } else {
        toast(tr('peer.addFailed'), 'bad');
      }
    } finally {
      setBusy(false);
    }
  };

  const scanNodeQr = async () => {
    if (!window.filamentPeers?.scanNodeQr) {
      toast(tr('peer.noScan'), 'warn');
      return;
    }
    setBusy(true);
    try {
      const info = await window.filamentPeers.scanNodeQr();
      if (info?.addr) {
        toast(tr('peer.added', { addr: info.addr }), 'ok');
      }
    } catch (e) {
      toast(e?.message || tr('peer.scanCancelled'), 'warn');
    } finally {
      setBusy(false);
    }
  };

  const removePeer = async (peer) => {
    setBusy(true);
    try {
      const ok = await window.filamentPeers.removePeer(peer);
      toast(ok ? tr('peer.removed', { addr: peer.addr }) : tr('peer.removeFailed'), ok ? 'ok' : 'bad');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <div className="row">
        <KPI label={tr('peer.connected')} value={peers.length} glyph={<Icon name="peers" size={18}/>} />
        <KPI label={tr('peer.bestLatency')} value={peers.length ? `${Math.min(...peers.map(p => p.latency_ms))} ms` : '—'} accent="var(--ok)" />
        <KPI label={tr('peer.bestHeight')} value={peers.length ? fmtHeight(Math.max(...peers.map(p => p.height))) : '—'} />
        {trust && (
          <TrustKPI
            label={tr('peer.floor')}
            value={`${trust.connected} / ${trust.required}`}
            sub={trust.trusted ? tr('peer.trusted') : tr('peer.insufficient')}
            tone={trust.trusted ? 'ok' : 'warn'}
            glyph={<Icon name="shield" size={16} />}
          />
        )}
      </div>

      {trust && !trust.trusted && (
        <InsufficientBanner connected={trust.connected} required={trust.required} context="peers" />
      )}

      <Card title={tr('peer.nodes')} right={<Pill kind={peers.length > 0 ? 'ok' : 'warn'}>{trn('app.peers', peers.length)}</Pill>}>
        {enriched.length === 0 ? (
          <div className="empty-state">{tr('peer.none')}</div>
        ) : (
          <PeerTable peers={enriched} perspective="connectivity" onRemovePeer={removePeer} removeBusy={busy} />
        )}
      </Card>

      <Card title={tr('peer.add')}>
        <div style={{ display:'flex', gap:10, flexWrap:'wrap' }}>
          <input
            type="text"
            value={newAddr}
            onChange={e => setNewAddr(e.target.value)}
            placeholder={tr('peer.addrHolder', { example: '203.0.113.10:8334' })}
            aria-label={tr('peer.add')}
            className="mono"
            disabled={busy}
            style={{ flex:'1 1 240px', height:36, padding:'0 12px', background:'var(--bg-4)', border:'1px solid var(--line-2)', borderRadius:'var(--r-1)', color:'var(--fg-1)', fontSize:13, outline:'none' }}
            onKeyDown={e => e.key === 'Enter' && addPeer()}
          />
          <button className="wiz-btn primary" style={{ height:36 }} onClick={addPeer} disabled={busy}>
            <Icon name="plus" size={12}/> {tr('peer.addBtn')}</button>
          {window.filamentMobile?.scanQrCode && (
            <button className="wiz-btn" style={{ height:36 }} onClick={scanNodeQr} disabled={busy} title={tr('peer.scanTitle')}>{tr('peer.scan')}</button>
          )}
        </div>
        <div className="hint" style={{ marginTop:8, fontSize:11 }}>
          {trRich('peer.hint', { uri: 'shishanet://host:port' })}
        </div>
      </Card>
    </div>
  );
}
