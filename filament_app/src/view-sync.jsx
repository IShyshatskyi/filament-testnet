// src/view-sync.jsx — FlyClient bootstrap progress, sampled blocks, MMR peaks

function ViewSync({ state, onNavigate }) {
  const { sync, chains, peer_trust, peers, peer_disagreement, divergence_escalation } = state;
  if (!sync) return <div style={{ color:'var(--fg-4)', fontSize:12, padding:32 }}>{tr('sync.unavailable')}</div>;

  const { phase, progress, synced_height, tip_height, sample_count, sample_target,
          peaks_count, proof_bytes_rx, spv_bytes_saved, bandwidth_ratio, confidence, last_proof_ms } = sync;

  const pct = (progress * 100).toFixed(1);
  const phasePill = statusKind(phase);
  const insufficient = phase === 'insufficient_peers' || (peer_trust && !peer_trust.trusted);

  const sig = disagreementSignature(peer_disagreement);
  const [disagreementDismissed, dismissDisagreement] = useDisagreementDismissed(sig);
  const disagreementIds = peer_disagreement ? minorityPeers(peer_disagreement) : null;
  const enrichedPeers = peer_trust
    ? enrichPeersFromTrust(peers, peer_trust.peers)
    : [];

  return (
    <div className="stack">

      {peer_disagreement && !disagreementDismissed && (
        <DisagreementBanner
          data={peer_disagreement}
          escalation={divergence_escalation}
          onDismiss={dismissDisagreement}
          onInspect={onNavigate ? () => onNavigate('peers') : undefined}
        />
      )}

      {insufficient && peer_trust && (
        <InsufficientBanner
          connected={peer_trust.connected}
          required={peer_trust.required}
          context="sync"
        />
      )}

      <Card title={tr('sync.title')} right={<Pill kind={phasePill}>{chainStatusText(phase)}</Pill>}>
        <div style={{ display:'flex', flexDirection:'column', gap:18 }}>
          <div>
            <div style={{ display:'flex', justifyContent:'space-between', alignItems:'baseline', marginBottom:8 }}>
              <span className="mono" style={{ fontSize:28, fontWeight:700, color:'var(--fg-1)', letterSpacing:'-0.03em' }}>{pct}%</span>
              <span className="dim" style={{ fontSize:12 }}>{tr('dash.sync.blocks', { progress: `${synced_height.toLocaleString()} / ${tip_height.toLocaleString()}` })}</span>
            </div>
            <div className="progress-track" style={{ height:7 }}>
              <div className={`progress-fill ${phase==='synced' ? 'ok' : 'warn'}`} style={{ width:`${pct}%` }} />
            </div>
          </div>

          <div style={{ display:'grid', gridTemplateColumns:'repeat(4, 1fr)', gap:24 }}>
            <SyncStat label={tr('sync.samples')} value={`${sample_count} / ${sample_target}`} />
            <SyncStat label={tr('sync.received')} value={fmtBytes(proof_bytes_rx)} color="var(--accent)" />
            <SyncStat label={tr('sync.saved')} value={fmtBytes(spv_bytes_saved)} color="var(--ok)" />
            <SyncStat label={tr('proof.confidence')} value={`${(confidence*100).toFixed(2)}%`} color={confidence > 0.99 ? 'var(--ok)' : 'var(--warn)'} />
          </div>
        </div>
      </Card>

      <div className="row">
        <KPI label={tr('proof.confidence')} value={`${(confidence*100).toFixed(4)}%`} accent="var(--ok)" glyph={<Icon name="shield" size={18}/>} />
        <KPI label={tr('proof.peaks')}  value={`${peaks_count}`} sub={<span dir="ltr">× 32 B</span>} glyph={<Icon name="chains" size={18}/>} />
        <KPI label={tr('sync.lastProof')} value={last_proof_ms ? `${last_proof_ms.toFixed(1)} ms` : '—'} glyph={<Icon name="spark" size={18}/>} />
        <KPI label={tr('sync.reduction')}  value={`${(1/bandwidth_ratio).toFixed(0)}×`} sub={tr('sync.vsSpv')} accent="var(--accent)" glyph={<Icon name="sync" size={18}/>} />
      </div>

      {peer_trust && (
        <TrustCard
          trust={peer_trust}
          hasDisagreement={!!peer_disagreement}
          disagreementPeerIds={disagreementIds}
          enrichedPeers={enrichedPeers}
        />
      )}

      <Card
        title={tr('sync.lagTitle')}
        right={<span className="dim" style={{ fontSize:11 }}>{tr('sync.caughtUp', { counts: `${chains.filter(c => (c.lag_blocks ?? 0) === 0).length} / ${chains.length}` })}</span>}
      >
        {chains.length === 0 ? (
          <div className="empty-state">{tr('dash.noChains')}</div>
        ) : (
        <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
          {chains.map(c => {
            const lag = c.lag_blocks ?? 0;
            const window = 64;
            const behindPct = Math.min(100, (lag / window) * 100);
            const caughtUp = lag === 0;
            const fillClass = c.status === 'fork' ? 'err' : caughtUp ? 'ok' : 'warn';
            return (
              <div key={c.chain_id} style={{ display:'grid', gridTemplateColumns:'180px 1fr 96px 96px 150px', alignItems:'center', gap:14, padding:'8px 4px', borderBottom:'1px solid var(--line-1)' }}>
                <span style={{ display:'inline-flex', alignItems:'center', gap:8, minWidth:0 }}>
                  <span className="chain-dot" style={{ background:c.color }} />
                  <span style={{ fontSize:12.5, color:'var(--fg-1)', fontWeight:600 }}>{chainLabel(c.is_beacon, c.chain_id - 1)}</span>
                  {c.is_beacon && (
                    <span style={{ fontSize:9, fontWeight:700, letterSpacing:'0.1em', padding:'1px 5px', borderRadius:3, background:'var(--bg-4)', color:'var(--fg-4)' }}>
                      {tr('common.beacon').toUpperCase()}
                    </span>
                  )}
                  {!c.is_beacon && (
                    <span className="slot-reserved" title={tr('sync.shardTrust')}>·</span>
                  )}
                </span>
                <div>
                  <div className="progress-track" style={{ height:5 }}>
                    <div className={`progress-fill ${fillClass}`} style={{ width: caughtUp ? '100%' : `${Math.max(6, 100 - behindPct)}%` }} />
                  </div>
                </div>
                <span className="mono dim" style={{ fontSize:11.5, textAlign:'end' }}>{fmtHeight(c.height)}</span>
                <span style={{ fontSize:11.5, textAlign:'end', color: caughtUp ? 'var(--ok)' : 'var(--warn)', fontWeight:600 }}>
                  {tr('sync.behind', { n: lag })}
                </span>
                <span style={{ display:'flex', justifyContent:'flex-end' }}>
                  <Pill kind={statusKind(c.status)}>{chainStatusText(c.status)}</Pill>
                </span>
              </div>
            );
          })}
        </div>
        )}
      </Card>

      <Card title={tr('sync.how')}>
        <p style={{ color:'var(--fg-3)', fontSize:12.5, lineHeight:1.7, margin:0 }}>{tr('sync.howText')}</p>
        <div style={{ display:'flex', gap:24, marginTop:16, flexWrap:'wrap' }}>
          <FeatureNote glyph={<Icon name="shield" size={14} />} title={tr('sync.f1')} body={tr('sync.f1Text')} />
          <FeatureNote glyph={<Icon name="sync" size={14} />} title={tr('sync.f2')} body={tr('sync.f2Text', { samples: sample_target, headers: tip_height.toLocaleString() })} />
          <FeatureNote glyph={<Icon name="chains" size={14} />} title={tr('sync.f3')} body={tr('sync.f3Text')} />
        </div>
      </Card>
    </div>
  );
}

function SyncStat({ label, value, color }) {
  return (
    <div>
      <div className="k-label">{label}</div>
      <div className="mono" style={{ fontSize:14, fontWeight:700, color: color||'var(--fg-1)', marginTop:2 }}>{value}</div>
    </div>
  );
}

function FeatureNote({ glyph, title, body }) {
  return (
    <div style={{ flex:1, minWidth:160 }}>
      <div style={{ display:'flex', alignItems:'center', gap:6, color:'var(--accent)', marginBottom:6 }}>
        {glyph}
        <span style={{ fontSize:11.5, fontWeight:600, letterSpacing:'0.04em', textTransform:'uppercase' }}>{title}</span>
      </div>
      <div style={{ fontSize:12, color:'var(--fg-3)', lineHeight:1.6 }}>{body}</div>
    </div>
  );
}
