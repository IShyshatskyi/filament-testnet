// src/view-chains.jsx — beacon + shard chain detail cards

function ViewChains({ state }) {
  const { chains, sync } = state;
  const beacon = chains.find(c => c.is_beacon);
  const shards = chains.filter(c => !c.is_beacon);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:18 }}>
      <div className="section-h">
        <span className="title">{tr('chain.title')}</span>
        <span className="rule" />
        <span className="dim" style={{ fontSize:11 }}>
          {tr('chain.summary', { total: chains.length, synced: chains.filter(c => c.status === 'synced').length })}
        </span>
      </div>

      {chains.length === 0 && (
        <div className="empty-state">{tr('dash.noChains')}</div>
      )}
      {beacon && <ChainCard chain={beacon} sync={sync} />}
      <div style={{ display:'grid', gridTemplateColumns:'repeat(auto-fill, minmax(340px, 1fr))', gap:14 }}>
        {shards.map(c => <ChainCard key={c.chain_id} chain={c} sync={null} />)}
      </div>
    </div>
  );
}

function ChainCard({ chain, sync }) {
  const { color, is_beacon, height, tip_hash, mmr_root, status, lag_blocks, proof_status, last_proof_at } = chain;
  const kind = statusKind(status);

  return (
    <Card title={
      <span style={{ display:'flex', alignItems:'center', gap:10 }}>
        <span className="chain-dot" style={{ background:color }} />
        {chainLabel(is_beacon, chain.chain_id - 1)}
        {is_beacon && (
          <span style={{ fontSize:9.5, fontWeight:700, letterSpacing:'.1em', padding:'2px 6px', borderRadius:4, background:'var(--bg-4)', color:'var(--fg-4)' }}>
            {tr('common.beacon').toUpperCase()}
          </span>
        )}
      </span>
    } right={<Pill kind={kind}>{chainStatusText(status)}</Pill>}>
      <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
        <div style={{ display:'flex', justifyContent:'space-between', alignItems:'baseline' }}>
          <span className="k-label" style={{ margin:0 }}>{tr('chain.height')}</span>
          <span className="mono" style={{ fontSize:15, color:'var(--fg-1)', fontWeight:600 }}>{fmtHeight(height)}</span>
        </div>

        {lag_blocks > 0 && (
          <div style={{ display:'flex', justifyContent:'space-between', alignItems:'baseline' }}>
            <span className="k-label" style={{ margin:0 }}>{tr('chain.behind')}</span>
            <span className="mono" style={{ fontSize:13, color:'var(--warn)', fontWeight:600 }}>{tr('ipp.blocks', { n: lag_blocks })}</span>
          </div>
        )}

        <div style={{ display:'flex', justifyContent:'space-between', alignItems:'baseline' }}>
          <span className="k-label" style={{ margin:0 }}>{tr('chain.tipHash')}</span>
          <span className="mono dim" style={{ fontSize:11.5 }}>{shortHash(tip_hash, 10, 6)}</span>
        </div>

        <div style={{ display:'flex', justifyContent:'space-between', alignItems:'baseline' }}>
          <span className="k-label" style={{ margin:0 }}>{tr('chain.mmrRoot')}</span>
          <span className="mono dim" style={{ fontSize:11.5 }}>{shortHash(mmr_root, 10, 6)}</span>
        </div>

        <div style={{ display:'flex', justifyContent:'space-between', alignItems:'center', marginTop:4 }}>
          <span className="k-label" style={{ margin:0 }}>{tr('chain.proof')}</span>
          <Pill kind={proof_status === 'verified' ? 'ok' : 'warn'}>{proof_status ? knownWord(`chain.proof.${proof_status}`, proof_status) : '—'}</Pill>
        </div>

        {last_proof_at != null && (
          <div style={{ display:'flex', justifyContent:'space-between', alignItems:'baseline' }}>
            <span className="k-label" style={{ margin:0 }}>{tr('chain.lastProved')}</span>
            <span className="mono dim" style={{ fontSize:11.5 }}>#{last_proof_at.toLocaleString()}</span>
          </div>
        )}

        {/* Sync progress for this chain (beacon only — shards don't carry the global sync object) */}
        {sync && status !== 'synced' && (
          <div>
            <div style={{ display:'flex', justifyContent:'space-between', fontSize:11, color:'var(--fg-4)', marginBottom:4 }}>
              <span>{tr('chain.progress')}</span>
              <span>{(sync.progress * 100).toFixed(1)}%</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width:`${(sync.progress * 100).toFixed(1)}%` }} />
            </div>
          </div>
        )}

        <div style={{ display:'flex', gap:6, marginTop:4 }}>
          <CopyButton text={mmr_root} label={tr('chain.copyRoot')} />
          <button className="toolbtn ghost" style={{ gap:6 }}>
            <Icon name="external" size={12} /> {tr('chain.explorer')}
          </button>
        </div>
      </div>
    </Card>
  );
}
