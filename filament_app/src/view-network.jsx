// src/view-network.jsx — L-UI-8: the network this Filament runs on and the run it belongs to.
// "This Filament" comes from GET /network (its own genesis: the same file the run pack's
// run_manifest.json describes). "Run" is the portal's card as Filament fetched it
// (GET /network/run, `portal_url`): schedule, fleet, topology, events, published addresses.
// Only what those two answered is shown, "n/a" until then; sample values exist only in mock.jsx.

const netNA = () => tr('common.notAvailable');

function netFmtTime(iso) {
  if (!iso) return netNA();
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return netNA();
  return `${d.toLocaleString()} · ${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

function runStatusKind(s) {
  if (s === 'running') return 'ok';
  if (s === 'planned' || s === 'paused') return 'warn';
  if (s === 'cancelled') return 'bad';
  return '';
}

function NetRow({ label, children, mono = true }) {
  return (
    <div style={{ display:'flex', justifyContent:'space-between', alignItems:'baseline', gap:16 }}>
      <span className="k-label" style={{ margin:0, flexShrink:0 }}>{label}</span>
      <span className={mono && children !== netNA() ? 'mono' : ''} style={{ fontSize:12.5, color:'var(--fg-1)', textAlign:'end', overflowWrap:'anywhere' }}>
        {children}
      </span>
    </div>
  );
}

// One comparison between Filament's own genesis and the card: equal, different, or one side unknown.
function MatchPill({ mine, theirs, okText, badText }) {
  if (mine == null || theirs == null || theirs === '') return <Pill>{tr('net.notComparable')}</Pill>;
  return String(mine).toLowerCase() === String(theirs).toLowerCase()
    ? <Pill kind="ok">{okText}</Pill>
    : <Pill kind="bad">{badText}</Pill>;
}

function ThisFilamentCard({ info, chains, peers }) {
  const shards = (chains || []).filter(c => !c.is_beacon);
  const beacon = (chains || []).find(c => c.is_beacon);
  return (
    <Card title={tr('net.this')} right={info ? <span className="dim">{info.source === 'genesis_file' ? tr('net.source.file') : tr('net.source.preset')}</span> : null}>
      <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
        {info && info.error && <div className="hint" style={{ color:'var(--warn)' }}><span dir="auto">{trServer(info.error)}</span></div>}
        <NetRow label={tr('app.nav.network')}>{info?.network || netNA()}</NetRow>
        <NetRow label={tr('net.genesisHash')}>
          {info?.genesis_hash
            ? <span style={{ display:'inline-flex', gap:8, alignItems:'center' }}>
                <span title={info.genesis_hash}>{shortHash(info.genesis_hash, 12, 8)}</span>
                <CopyButton text={info.genesis_hash}  />
              </span>
            : netNA()}
        </NetRow>
        <NetRow label={tr('net.genesisShards')}>{info?.genesis_shard_count ?? netNA()}</NetRow>
        <NetRow label={tr('net.epochLength')} mono={false}>{info?.epoch_length != null ? tr('ipp.blocks', { n: info.epoch_length }) : netNA()}</NetRow>
        <NetRow label={tr('dash.beaconHeight')}>{beacon ? fmtHeight(beacon.height) : netNA()}</NetRow>
        <NetRow label={tr('net.followed')} mono={false}>
          {shards.length ? shards.map(c => shardLabel(c.shard_id ?? c.chain_id - 1)).join(', ') : netNA()}
        </NetRow>
        <NetRow label={tr('app.nav.peers')}>{peers ? peers.length : netNA()}</NetRow>
        <div className="hint">{tr('net.genesisHint')}</div>
      </div>
    </Card>
  );
}

function RunChecks({ card, info }) {
  const g = card.genesis;
  const p = card.params || {};
  const net = (card.access && card.access.filamentNetwork) || card.network;
  return (
    <Card title={tr('net.match')}>
      <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
        <NetRow label={tr('app.nav.network')} mono={false}>
          <span className="mono" style={{ marginInlineEnd:8 }}>{net || netNA()}</span>
          <MatchPill mine={info?.network} theirs={net} okText={tr('net.same')} badText={tr('net.different')} />
        </NetRow>
        <NetRow label={tr('net.genesisHash')} mono={false}>
          {g && g.published
            ? <MatchPill mine={info?.genesis_hash} theirs={g.hash} okText={tr('net.sameChain')} badText={tr('net.otherChain')} />
            : <Pill kind="warn">{tr('net.notPublished')}</Pill>}
        </NetRow>
        <NetRow label={tr('net.genesisShards')} mono={false}>
          <span className="mono" style={{ marginInlineEnd:8 }}>{p.startingShardCount ?? netNA()}</span>
          <MatchPill mine={info?.genesis_shard_count} theirs={p.startingShardCount} okText={tr('net.same')} badText={tr('net.different')} />
        </NetRow>
        <NetRow label={tr('net.epochLength')} mono={false}>
          <span className="mono" style={{ marginInlineEnd:8 }}>{p.epochLength ?? netNA()}</span>
          <MatchPill mine={info?.epoch_length} theirs={p.epochLength} okText={tr('net.same')} badText={tr('net.different')} />
        </NetRow>
        {g && g.published && info?.genesis_hash && g.hash && info.genesis_hash.toLowerCase() !== g.hash.toLowerCase() && (
          <div className="hint" style={{ color:'var(--bad)' }}>
            {trRich('net.wrongGenesis', { option: '--genesis' })}
          </div>
        )}
      </div>
    </Card>
  );
}

function RunCardView({ run, info }) {
  const card = run.card;
  const p = card.params || {};
  const access = card.access || {};
  const nodes = (card.fleet && card.fleet.nodes) || [];
  const events = card.events || [];
  const plans = card.paramPlans || [];
  return (
    <>
      <Card title={card.title ? <span dir="auto">{card.title}</span> : tr('net.run')} right={card.status ? <Pill kind={runStatusKind(card.status)}>{knownWord(`net.run.${card.status}`, card.status)}</Pill> : null}>
        <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
          <NetRow label={tr('net.starts')}>{netFmtTime(card.schedule && card.schedule.startAt)}</NetRow>
          <NetRow label={tr('net.ends')}>{netFmtTime(card.schedule && card.schedule.endAt)}</NetRow>
          <NetRow label={tr('net.interval')}>{p.targetBlockIntervalSecs != null ? `${p.targetBlockIntervalSecs} s` : netNA()}</NetRow>
          <NetRow label={tr('net.maxBlock')}>{p.maxBlockSizeBytes != null ? fmtBytes(p.maxBlockSizeBytes) : netNA()}</NetRow>
          <NetRow label={tr('net.profile')}>{p.profile || netNA()}</NetRow>
          {card.notes && <div dir="auto" style={{ fontSize:12.5, color:'var(--fg-2)', whiteSpace:'pre-wrap' }}>{card.notes}</div>}
        </div>
      </Card>

      <RunChecks card={card} info={info} />

      <div style={{ display:'grid', gridTemplateColumns:'repeat(auto-fill, minmax(320px, 1fr))', gap:14 }}>
        <Card title={tr('net.fleet')} right={card.fleet ? <span className="mono dim" dir="auto">{card.fleet.summary}</span> : null}>
          {nodes.length === 0 ? <div className="empty-state">{netNA()}</div> : (
            <div style={{ display:'flex', flexDirection:'column', gap:6 }}>
              {nodes.map(n => (
                <NetRow key={n.label} label={n.label}>{n.kind}{n.role ? ` · ${n.role}` : ''}</NetRow>
              ))}
            </div>
          )}
        </Card>
        <Card title={tr('net.topology')} right={card.topology ? <span className="mono dim">{card.topology.kind}</span> : null}>
          <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
            <div style={{ fontSize:12.5, color:'var(--fg-2)' }}><span dir="auto">{(card.topology && card.topology.description) || netNA()}</span></div>
            {card.topology && card.topology.diagram && (
              <pre className="mono" dir="ltr" style={{ margin:0, fontSize:12, color:'var(--fg-1)', background:'var(--bg-3)', padding:10, borderRadius:8, overflowX:'auto' }}>
                {card.topology.diagram}
              </pre>
            )}
          </div>
        </Card>
      </div>

      <Card title={tr('net.addresses')}>
        <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
          {[[tr('net.pools'), access.pools], [tr('net.keystones'), access.keystones], [tr('net.indexers'), access.indexers]].map(([label, list]) => (
            <NetRow key={label} label={label}>
              {list && list.length
                ? list.map(a => (
                    <span key={a} style={{ display:'flex', gap:8, justifyContent:'flex-end', alignItems:'center' }}>
                      {a} <CopyButton text={a}  />
                    </span>
                  ))
                : netNA()}
            </NetRow>
          ))}
          <div className="hint">{tr('net.addressesHint')}</div>
        </div>
      </Card>

      {(events.length > 0 || plans.length > 0) && (
        <Card title={tr('net.events')}>
          <div style={{ display:'flex', flexDirection:'column', gap:10 }}>
            {events.map(e => (
              <div key={e.id} style={{ display:'flex', flexDirection:'column', gap:4 }}>
                <div style={{ display:'flex', justifyContent:'space-between', gap:12 }}>
                  <span style={{ fontSize:12.5, color:'var(--fg-1)' }} dir="auto">{e.summary}</span>
                  <Pill kind={e.status === 'in_progress' ? 'acc' : e.status === 'done' ? 'ok' : ''}>{knownWord(`net.event.${e.status}`, e.status)}</Pill>
                </div>
                <span className="dim" style={{ fontSize:11.5 }}>
                  {knownWord(`net.kind.${e.kind}`, e.kind)} · {netFmtTime(e.at)}
                  {e.durationSecs != null ? ` · ${tr('net.minutes', { n: Math.round(e.durationSecs / 60) })}` : ''}
                  {e.targets && e.targets.length ? ` · ${e.targets.join(', ')}` : ''}
                </span>
              </div>
            ))}
            {plans.map(pl => (
              <div key={pl.id} style={{ display:'flex', flexDirection:'column', gap:4 }}>
                <span style={{ fontSize:12.5, color:'var(--fg-1)' }} dir="auto">{pl.summary}</span>
                <span className="dim" style={{ fontSize:11.5 }}>{pl.at ? netFmtTime(pl.at) : tr('net.noDate')}{pl.detail ? ` · ${pl.detail}` : ''}</span>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="hint">
        {tr('net.updated', { time: netFmtTime(card.updatedAt) })}
        {run.fetched_at ? ` · ${tr('net.fetched', { time: netFmtTime(new Date(run.fetched_at * 1000).toISOString()) })}` : ''}
        {run.source ? <> · <span dir="ltr">{run.source}</span></> : ''}
      </div>
    </>
  );
}

function RunSection({ run, info }) {
  let body = null;
  if (run == null) {
    body = <div className="empty-state">{tr('net.waiting')}</div>;
  } else if (run.unavailable) {
    body = <div className="empty-state">{tr('net.httpOnly')}</div>;
  } else if (!run.configured) {
    body = (
      <div className="empty-state">
        {trRich('net.noPortal', { option: '--portal-url <portal API URL>' })}
      </div>
    );
  } else if (run.error) {
    body = (
      <Card title={tr('net.run')}>
        <div className="hint" style={{ color:'var(--warn)' }}>
          {tr('net.cardFailed', { error: trServer(run.error) })}{run.source ? ` (${run.source})` : ''}
        </div>
      </Card>
    );
  } else if (run.card) {
    return <RunCardView run={run} info={info} />;
  }
  return body;
}

// The shards Filament follows, why, and how far each one is. Only those the user added can be taken off the list.
function FollowedShardsCard() {
  const followed = useFollowedShards();
  const [busy, setBusy] = React.useState(null);
  const [error, setError] = React.useState('');
  const [number, setNumber] = React.useState('');   // as people count them, from 1
  const change = async (id, act) => {
    setBusy(id); setError('');
    const r = await act(id);
    setBusy(null);
    if (!r.ok) setError(trServer(r.body?.error) || tr('common.notAvailable'));
    return r.ok;
  };
  const wanted = /^[1-9]\d{0,4}$/.test(number.trim()) ? Number(number) - 1 : null;
  const add = async e => {
    e.preventDefault();
    if (wanted != null && await change(wanted, followed.follow)) setNumber('');
  };
  if (!followed.shards) return null;   // an older service or the desktop app does not say
  return (
    <Card title={tr('net.followed')} right={<span className="mono dim">{followed.shards.length}</span>}>
      <div className="hint" style={{ marginBottom:10 }}>{tr('net.follow.hint')}</div>
      <div style={{ display:'flex', flexDirection:'column', gap:8, maxHeight:360, overflowY:'auto' }}>
        {followed.shards.map(s => {
          const problem = s.status === 'synced' ? null : syncProblem(s.problem);
          return (
            <div key={s.shard_id} style={{ display:'flex', flexWrap:'wrap', alignItems:'center', gap:8 }}>
              <span style={{ minWidth:72 }}>{shardLabel(s.shard_id)}</span>
              <Pill kind={s.status === 'synced' ? 'ok' : 'warn'}>{problem ? tr('wallet.sync.cannot') : chainStatusText(s.status)}</Pill>
              {s.height > 0 && <span className="dim">{tr('wallet.sync.at', { height: s.height.toLocaleString() })}</span>}
              <span className="dim">{(s.because || []).map(b => knownWord(`net.follow.${b}`, b)).join(', ')}</span>
              {(s.because || []).includes('added') && (
                <button type="button" className="toolbtn" disabled={busy != null} onClick={() => change(s.shard_id, followed.unfollow)}
                  aria-label={`${tr('net.follow.stop')}: ${shardLabel(s.shard_id)}`}>{tr('net.follow.stop')}</button>
              )}
              {problem && <SyncProblemText problem={problem} />}
            </div>
          );
        })}
      </div>
      <form className="field" onSubmit={add} style={{ display:'flex', flexDirection:'row', flexWrap:'wrap', alignItems:'center', gap:8, marginTop:12 }}>
        <input inputMode="numeric" style={{ width:160 }} value={number} onChange={e => setNumber(e.target.value)}
          placeholder={tr('net.follow.number')} aria-label={tr('net.follow.number')} />
        <button type="submit" className="toolbtn" disabled={wanted == null || busy != null}>{tr('net.follow.add')}</button>
      </form>
      {error && <div role="alert" style={{ color:'var(--bad)' }}>{error}</div>}
    </Card>
  );
}

function ViewNetwork({ state }) {
  const info = state.network_info || null;
  const run = state.run_card ?? null;
  return (
    <div style={{ display:'flex', flexDirection:'column', gap:18 }}>
      <div className="section-h">
        <span className="title">{tr('app.nav.network')}</span>
        <span className="rule" />
        <span className="mono dim" style={{ fontSize:11 }}>{info?.network || netNA()}</span>
      </div>
      <ThisFilamentCard info={info} chains={state.chains} peers={state.peers} />
      <FollowedShardsCard />
      <div className="section-h">
        <span className="title">{tr('net.run')}</span>
        <span className="rule" />
      </div>
      <RunSection run={run} info={info} />
    </div>
  );
}

window.ViewNetwork = ViewNetwork;
