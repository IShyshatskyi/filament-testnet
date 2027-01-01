// src/view-dashboard.jsx — Filament light client dashboard

function ViewDashboard({ state }) {
  const { balance, balance_unconfirmed, balance_partial, chains, sync, tx_history, alerts, criticalCount } = state;
  const beacon = chains.find(c => c.is_beacon) || chains[0];

  const { sent } = useSentList();
  const flight = fundsInFlight(sent, state.utxos);
  const confirmedStr   = fmtCoins(balance, 4);
  // FIL-BALANCE-1: the indexer refused to sum (413, too many outputs) — the figure is the
  // sum of the UTXO pages read and may be short.
  const unconfStr      = balance_partial
    ? <span title={tr('dash.atLeastHint')}>{tr('dash.atLeast')}</span>
    : balance_unconfirmed > 0 ? tr('dash.unconfirmed', { amount: fmtCoins(balance_unconfirmed, 4) }) : null;
  const shards         = chains.filter(c => !c.is_beacon);
  // L-UI-3: how many shards the network has at genesis (`GET /network`), when the backend says. Never fewer than followed.
  const networkShards  = state.network_info?.genesis_shard_count ?? null;
  const shardTotal     = Math.max(networkShards ?? 0, shards.length);
  const allSynced      = chains.every(c => c.status === 'synced');
  const txLines        = paymentHistory(tx_history, sent);
  const recentTxs      = txLines.slice(0, 5);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:20 }}>

      {/* Sync banner — only show when not fully synced */}
      {sync && sync.phase !== 'synced' && (
        <div className="alert-banner warn">
          <Icon name="sync" size={16} />
          <div className="body">
            <div style={{ fontWeight:600, fontSize:12.5, marginBottom:6, color:'var(--warn)' }}>
              {sync.phase === 'bootstrapping' ? tr('dash.sync.bootstrapping')
                : sync.phase === 'genesis_only' ? tr('dash.sync.genesis')
                : tr('dash.sync.headers')}
            </div>
            <div className="progress-track" style={{ marginBottom:5 }}>
              <div className="progress-fill warn" style={{ width:`${(sync.progress*100).toFixed(1)}%` }} />
            </div>
            <div style={{ fontSize:11, color:'var(--fg-3)', fontFamily:'var(--font-mono)' }}>
              {tr('dash.sync.blocks', { progress: `${sync.synced_height.toLocaleString()} / ${sync.tip_height.toLocaleString()}` })}
              {sync.phase === 'bootstrapping' && ` · ${tr('dash.sync.samples', { samples: `${sync.sample_count}/${sync.sample_target}`, bytes: fmtBytes(sync.proof_bytes_rx) })}`}
            </div>
          </div>
          <Pill kind="warn">{chainStatusText(['bootstrapping', 'genesis_only'].includes(sync.phase) ? sync.phase : 'syncing')}</Pill>
        </div>
      )}

      {/* Critical alert banner */}
      {criticalCount > 0 && (
        <div className="alert-banner bad">
          <Icon name="bell" size={16} />
          <div className="body" style={{ fontSize:12.5, color:'var(--bad)', fontWeight:500 }}>
            <span dir="auto">{trServer(alerts.find(a=>a.severity==='CRITICAL')?.body) || trn('dash.criticalAlerts', criticalCount)}</span>
          </div>
          <Pill kind="bad">{tr('dash.critical', { n: criticalCount })}</Pill>
        </div>
      )}

      {/* KPI row */}
      <div style={{ display:'flex', gap:14, flexWrap:'wrap' }}>
        <KPI primary label={tr('dash.balance')} value={confirmedStr} sub={[flight.shard, flight.beacon].some(t => t.held || t.maturing) ? <InFlightLines flight={flight} /> : unconfStr} accent="var(--accent)" glyph={<Icon name="wallet" size={18}/>} />
        <KPI label={tr('dash.beaconHeight')}
             value={beacon ? fmtHeight(beacon.height) : '—'}
             sub={beacon ? <Pill kind={statusKind(beacon.status)}>{chainStatusText(beacon.status)}</Pill> : null}
             glyph={<Icon name="chains" size={18}/>} />
        <KPI label={tr('dash.activeShards')}
             value={shards.filter(c=>c.status==='synced').length + ' / ' + shardTotal}
             sub={shards.length === 0
               ? <Pill title={networkShards != null ? tr('dash.beaconOnlyHintCount', { n: networkShards }) : tr('dash.beaconOnlyHint')}>{tr('dash.beaconOnly')}</Pill>
               : shards.length < shardTotal
                 ? <Pill title={tr('dash.followingHint', { n: shards.length, total: shardTotal })}>{tr('dash.following', { n: shards.length, total: shardTotal })}</Pill>
                 : allSynced ? <Pill kind="ok">{tr('dash.allSynced')}</Pill> : <Pill kind="warn">{tr('dash.partial')}</Pill>}
             glyph={<Icon name="sync" size={18}/>} />
        <KPI label={tr('dash.confidence')}
             value={sync ? (sync.confidence*100).toFixed(2)+'%' : '—'}
             sub={!sync ? null
               : sync.phase==='synced' ? <Pill kind="ok">{tr('wallet.receive.verified')}</Pill>
               : <Pill kind="warn">{tr('sent.stage.pending')}</Pill>}
             accent="var(--ok)"
             glyph={<Icon name="shield" size={18}/>} />
      </div>

      {/* Chain overview + Recent transactions */}
      <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:16, alignItems:'flex-start' }}>

        <Card title={tr('app.nav.chains')} right={<SyncBadge sync={sync} />}>
          {chains.length === 0 ? (
            <div className="empty-state">{tr('dash.noChains')}</div>
          ) : (
            <div>
              {chains.map(c => (
                <div key={c.chain_id} className="chain-row">
                  <span className="chain-dot" style={{ background:c.color }} />
                  <span className="chain-name">{chainLabel(c.is_beacon, c.chain_id - 1)}</span>
                  <span className="chain-meta">{fmtHeight(c.height)}</span>
                  <Pill kind={statusKind(c.status)}>{chainStatusText(c.status)}</Pill>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card title={tr('dash.recent')} right={<span className="dim" style={{fontSize:11}}>{tr('dash.total', { n: txLines.length })}</span>}>
          {recentTxs.length === 0 ? (
            <div className="empty-state">{tr('dash.noTx')}</div>
          ) : (
            <table className="tbl">
              <thead><tr><th>{tr('wallet.col.type')}</th><th>{tr('wallet.col.amount')}</th><th>{tr('wallet.col.block')}</th><th>{tr('dash.status')}</th></tr></thead>
              <tbody>
                {recentTxs.map(tx => (
                  <tr key={tx.id}>
                    <td><Pill kind={tx.type==='receive'?'ok':'acc'}>{tx.type==='receive' ? tr('wallet.received') : tr('wallet.sent')}</Pill></td>
                    <td className="mono" style={{ color: tx.type==='receive' ? 'var(--ok)' : 'var(--fg-2)' }}>
                      {tx.type==='receive' ? '+' : ''}{Math.abs(tx.value).toFixed(4)}
                    </td>
                    <td className="mono dim">{tx.height ? `#${tx.height.toLocaleString()}` : '—'}</td>
                    <td><TxStagePill tx={tx} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>

      {/* MMR peaks summary */}
      {sync && (
        <Card title={tr('dash.mmr')} right={<span className="dim" style={{fontSize:11}}>{tr('dash.peaks', { n: sync.peaks_count })}</span>}>
          <div style={{ display:'grid', gridTemplateColumns:'repeat(4, minmax(0, 1fr))', gap:24 }}>
            <MmrStat label={tr('dash.peaksStored')} value={<span dir="ltr">{sync.peaks_count} × 32 B</span>} sub={tr('dash.bytesTotal', { n: sync.peaks_count * 32 })} accent="var(--accent)" />
            <MmrStat label={tr('dash.saved')} value={<span dir="ltr">{fmtBytes(sync.spv_bytes_saved || 0)}</span>} sub={tr('dash.savedHint')} accent="var(--ok)" />
            <MmrStat label={tr('dash.ratio')} value={sync.bandwidth_ratio ? (sync.bandwidth_ratio * 100).toFixed(1) + '%' : '—'} sub={tr('dash.ratioHint')} />
            <MmrStat label={tr('dash.lastProof')} value={sync.last_proof_ms ? <span dir="ltr">{sync.last_proof_ms.toFixed(1)} ms</span> : '—'} sub={tr('dash.lastProofHint')} muted={!sync.last_proof_ms} />
          </div>
        </Card>
      )}
    </div>
  );
}

function MmrStat({ label, value, sub, accent, muted }) {
  return (
    <div>
      <div className="k-label">{label}</div>
      <div style={{ fontSize:20, fontWeight:700, color: muted ? 'var(--fg-4)' : (accent || 'var(--fg-1)'), fontVariantNumeric:'tabular-nums', letterSpacing:'-0.02em' }}>
        {value}
      </div>
      <div className="k-sub">{sub}</div>
    </div>
  );
}
