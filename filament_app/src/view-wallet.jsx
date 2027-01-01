// src/view-wallet.jsx — send, receive, transaction history, UTXO list
// Balance overview strip on top: IppWalletSummary (ipp-shared.jsx).

function ViewWallet({ state, toast, onNavigate }) {
  const [tab, setTab] = React.useState('history');
  const id = React.useId();
  const tabRefs = React.useRef({});
  const TABS = [
    ['history',  tr('wallet.tab.history')],
    ['receive',  tr('wallet.tab.receive')],
    ['send',     tr('wallet.tab.send')],
    ['invoices', tr('wallet.tab.invoices')],
    ['utxos',    tr('wallet.tab.utxos')],
  ];
  const onTabKeyDown = (e, k) => {
    const index = TABS.findIndex(([key]) => key === k);
    let next;
    // The tabs run right to left in Arabic, so the arrow keys swap.
    const [forward, back] = i18nDir() === 'rtl' ? ['ArrowLeft', 'ArrowRight'] : ['ArrowRight', 'ArrowLeft'];
    if (e.key === forward) next = (index + 1) % TABS.length;
    else if (e.key === back) next = (index - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = TABS.length - 1;
    else return;
    e.preventDefault();
    const key = TABS[next][0];
    setTab(key);
    tabRefs.current[key]?.focus();
  };
  return (
    <div style={{ display:'flex', flexDirection:'column', gap:0 }}>
      <WalletAccountBar onNavigate={onNavigate} toast={toast} />
      <IppWalletSummary state={state} onNavigate={onNavigate} />
      <div className="tabs" role="tablist" aria-label={tr('app.nav.wallet')} aria-orientation="horizontal">
        {TABS.map(([k, label]) => (
          <button type="button" key={k} ref={el => { tabRefs.current[k] = el; }}
                  id={`${id}-tab-${k}`} role="tab" tabIndex={tab === k ? 0 : -1}
                  aria-controls={`${id}-panel-${k}`} aria-selected={tab === k}
                  className={`tab${tab === k ? ' active' : ''}`}
                  onClick={() => setTab(k)} onKeyDown={e => onTabKeyDown(e, k)}>
            {label}
          </button>
        ))}
      </div>
      {TABS.map(([k]) => (
        <div key={k} id={`${id}-panel-${k}`} role="tabpanel" aria-labelledby={`${id}-tab-${k}`}
             hidden={tab !== k} tabIndex={0}>
          {tab === k && k === 'history'  && <WalletHistory  state={state} />}
          {tab === k && k === 'receive'  && <WalletReceive  state={state} toast={toast} />}
          {tab === k && k === 'send'     && <WalletSend     state={state} toast={toast} />}
          {tab === k && k === 'invoices' && <WalletInvoices state={state} toast={toast} />}
          {tab === k && k === 'utxos'    && <WalletUTXOs    state={state} />}
        </div>
      ))}
    </div>
  );
}

// ── Pending TX banner (FI-5) ─────────────────────────────────────────────────

function PendingTxBanner() {
  const { pending } = window.filamentTxWatch?.usePendingTxWatch?.() ?? { pending: {} };
  const entries = Object.values(pending);
  if (!entries.length) return null;

  return (
    <div className="ptx-wrap" role="status" aria-live="polite" aria-label={tr('wallet.watched')}>
      <div className="ptx-head">
        <span className="ptx-title">{tr('wallet.watched')}</span>
        <span className="ptx-count mono dim">{entries.length}</span>
      </div>
      <ul className="ptx-list">
        {entries.map(tx => {
          const stage = txConfirmationStage(tx);
          return (
            <li key={tx.txid} className={`ptx-row ${stage.kind}`}>
              <span className="ptx-id mono">{tx.txid?.slice(0, 12)}…</span>
              <Pill kind={stage.kind}>{stage.label}</Pill>
              <CopyButton
                text={tx.txid}
                aria-label={tr('wallet.copyFullTx', { txid: `${tx.txid?.slice(0, 12)}…` })}
              />
            </li>
          );
        })}
      </ul>
    </div>
  );
}

// ── History ───────────────────────────────────────────────────────────────────

/** Under the amount: who was paid and the fee, or that the figure is everything that left the wallet. */
function PaymentNote({ tx }) {
  const name = contactName(useContacts(), tx.to);
  if (tx.type !== 'send') return null;
  const parts = tx.net ? [tr('wallet.history.net')]
    : [tx.to && tr('wallet.history.to', { to: name ? `${name} (${shortHash(tx.to)})` : shortHash(tx.to) }), tx.fee > 0 && tr('wallet.history.fee', { fee: tx.fee.toFixed(8) })].filter(Boolean);
  return parts.length ? <div className="dim" style={{ fontSize:10.5, fontWeight:400 }}>{parts.join(' · ')}</div> : null;
}

/** "What do these words mean?": each word exactly as the tab shows it, with one plain sentence. */
function WordHelp({ words }) {
  return (
    <details style={{ fontSize:12 }}>
      <summary style={{ cursor:'pointer', color:'var(--fg-3)' }}>{tr('wallet.help.title')}</summary>
      <dl style={{ display:'grid', gridTemplateColumns:'max-content 1fr', gap:'6px 16px', margin:'10px 0 0' }}>
        {words.map(([word, key]) => <React.Fragment key={key}><dt><strong>{word}</strong></dt><dd className="dim" style={{ margin:0 }}>{tr(key, { fix: tr('sent.fix') })}</dd></React.Fragment>)}
      </dl>
    </details>
  );
}
const historyWords = () => [
  [tr('wallet.col.outpoint'), 'wallet.help.outpoint'],
  [tr('tx.mempool'), 'wallet.help.mempool'],
  [tr('tx.inBlock'), 'wallet.help.inBlock'],
  [tr('tx.confirmed'), 'wallet.help.confirmed'],
  [tr('tx.leftBlock'), 'wallet.help.leftBlock'],
  ...['included', 'pending', 'stuck', 'replaced', 'conflicted', 'unchecked', 'unknown'].map(k => [tr(`sent.stage.${k}`), `wallet.help.${k}`]),
  [chainStatusText('synced'), 'wallet.help.synced'],
  [chainStatusText('bootstrapping'), 'wallet.help.bootstrapping'],
  [chainStatusText('insufficient_peers'), 'wallet.help.insufficientPeers'],
  [tr('wallet.sync.unfollowed'), 'wallet.help.unfollowed'],
];
const utxoWords = () => [
  ['UTXO', 'wallet.help.utxo'],
  [tr('wallet.normal'), 'wallet.help.payment'],
  [tr('wallet.coinbase'), 'wallet.help.mined'],
  [tr('wallet.maturesIn', { n: 12 }), 'wallet.help.maturesIn'],
  [tr('wallet.col.output'), 'wallet.help.outpoint'],
  [tr('wallet.col.confirmations'), 'wallet.help.confirmations'],
];

/** The shards this Filament follows, or null where the service does not say (an older one, the desktop app). Also on the Network page. */
function useFollowedShards() {
  const [shards, setShards] = React.useState(null);
  const take = r => { if (r.ok) setShards(r.body.shards || []); return r; };
  React.useEffect(() => {
    let alive = true;
    const load = () => window.filamentShards.list().then(r => { if (alive) take(r); });
    load();
    const timer = setInterval(load, 5000);
    return () => { alive = false; clearInterval(timer); };
  }, []);
  return { shards, follow: id => window.filamentShards.follow(id).then(take), unfollow: id => window.filamentShards.unfollow(id).then(take) };
}

/** What keeps a shard from syncing, with the service's own words for a report. */
function SyncProblemText({ problem }) {
  return (
    <span style={{ flexBasis:'100%', color:'var(--warn)', overflowWrap:'anywhere' }}>
      {tr(problem.key, problem.vars)}
      {problem.detail && <span className="mono dim" dir="ltr" style={{ display:'block', fontSize:11 }}>{problem.detail}</span>}
    </span>
  );
}

/** Whether the chain of a transaction is followed and up to date, with the button that changes it. */
function TxChainSync({ tx, chains, followed }) {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const sync = txChainSync(tx, chains, followed.shards);
  const act = async () => {
    setBusy(true); setError('');
    const r = await followed.follow(tx.shard_id || 0);
    setBusy(false);
    if (!r.ok) setError(trServer(r.body?.error) || tr('common.notAvailable'));
  };
  const chain = chainLabel(!!tx.beacon, tx.shard_id);
  return (
    <div style={{ display:'flex', flexWrap:'wrap', alignItems:'center', gap:8 }}>
      <Pill kind={sync.state === 'synced' ? 'ok' : sync.state === 'unknown' ? undefined : 'warn'}>
        {sync.problem ? tr('wallet.sync.cannot') : sync.state === 'unfollowed' ? tr('wallet.sync.unfollowed') : sync.state === 'unknown' ? tr('common.notAvailable') : chainStatusText(sync.state)}
      </Pill>
      {sync.height > 0 && <span className="dim">{tr('wallet.sync.at', { height: sync.height.toLocaleString() })}</span>}
      {sync.canFollow && (
        <button type="button" className="toolbtn" disabled={busy} onClick={act}>
          {sync.state === 'unfollowed' ? tr('wallet.sync.follow', { chain }) : tr('wallet.sync.now')}
        </button>
      )}
      {sync.state !== 'synced' && sync.state !== 'unknown' && <span className="dim">{tr('wallet.sync.why', { chain })}</span>}
      {sync.problem && <SyncProblemText problem={sync.problem} />}
      {error && <span role="alert" style={{ color:'var(--bad)' }}>{error}</span>}
    </div>
  );
}

function TxDetails({ tx, chains, followed }) {
  const id = historyIdCopyText(tx);
  const rows = [
    [tr('wallet.col.amountCoins'), <span className="mono">{Math.abs(tx.value).toFixed(8)}</span>],
    tx.type === 'send' && tx.to && [tr('sent.col.to'), <span className="mono">{tx.to}</span>],
    tx.fee > 0 && [tr('send.feeRow'), <span className="mono">{tx.fee.toFixed(8)}</span>],
    [tr('wallet.col.block'), <span className="mono">{tx.height != null ? `#${tx.height.toLocaleString()}` : '—'}</span>],
    id && [tr('wallet.col.outpoint'), <span className="mono">{id}</span>],
    [tr('wallet.sync.title'), <TxChainSync tx={tx} chains={chains} followed={followed} />],
  ].filter(Boolean);
  return (
    <dl style={{ display:'grid', gridTemplateColumns:'max-content 1fr', gap:'6px 16px', margin:0, fontSize:11.5, overflowWrap:'anywhere' }}>
      {rows.map(([k, v]) => <React.Fragment key={k}><dt className="dim">{k}</dt><dd style={{ margin:0 }}>{v}</dd></React.Fragment>)}
    </dl>
  );
}

function WalletHistory({ state }) {
  const { sent } = useSentList();
  const txs = paymentHistory(state.tx_history, sent);
  const followed = useFollowedShards();
  const [filter, setFilter] = React.useState('all');
  const [open, setOpen] = React.useState(null);
  const visible = txs.filter(tx => filter==='all' || tx.type===filter);
  const showSent = filter !== 'receive';
  const keyOf = tx => `${tx.type}:${historyIdCopyText(tx) || tx.id}:${tx.height}`;

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:14 }}>
      <div style={{ display:'flex', alignItems:'center', gap:8 }}>
        {['all','receive','send'].map(f => (
          <button key={f} type="button" aria-pressed={filter===f} className={`toolbtn${filter===f?' primary':''}`} onClick={()=>setFilter(f)}
                  style={filter===f?{}:{background:'transparent',border:'1px solid var(--line-2)'}}>
            {f==='all' ? tr('wallet.filter.all') : f==='receive' ? tr('wallet.received') : tr('wallet.sent')}
          </button>
        ))}
        <span className="spacer" />
        <span className="dim" style={{fontSize:11}}>{trn('wallet.txCount', visible.length)}</span>
      </div>
      {showSent && <PendingTxBanner />}
      {showSent && <SentTransactions />}

      {visible.length === 0 ? (showSent && sent.length > 0) ? null : (
        <div style={{ color:'var(--fg-4)', fontSize:12, textAlign:'center', padding:32 }}>{tr('wallet.noTx')}</div>
      ) : (
        <Card pad={0}>
          <table className="tbl">
            <thead>
              <tr><th>{tr('wallet.col.type')}</th><th>{tr('wallet.col.amountCoins')}</th><th>{tr('wallet.col.block')}</th><th>{tr('wallet.col.shard')}</th><th>{tr('wallet.col.confirmations')}</th><th>{tr('wallet.col.outpoint')}</th><th aria-label={tr('wallet.details')} /></tr>
            </thead>
            <tbody>
              {visible.map(tx => { const key = keyOf(tx); return (
                <React.Fragment key={key}>
                <tr>
                  <td><Pill kind={tx.type==='receive'?'ok':'acc'}>{tx.type==='receive'?tr('wallet.received'):tr('wallet.sent')}</Pill></td>
                  <td className="mono" style={{ color:tx.type==='receive'?'var(--ok)':'var(--fg-2)', fontWeight:600 }}>
                    {tx.type==='receive' ? '+' : ''}{Math.abs(tx.value).toFixed(4)}
                    <PaymentNote tx={tx} />
                  </td>
                  <td className="mono dim">{tx.height != null ? `#${tx.height.toLocaleString()}` : '—'}</td>
                  <td className="dim">{chainLabel(!!tx.beacon, tx.shard_id)}</td>
                  <td><TxStagePill tx={tx} /></td>
                  <td className="mono dim" style={{fontSize:10.5}}>
                    {historyIdLabel(tx)}
                    {historyIdCopyText(tx) ? (
                      <button className="toolbtn" style={{marginInlineStart:6,height:20,fontSize:10,padding:'0 6px'}}
                              onClick={()=>copyText(historyIdCopyText(tx))}>{tr('common.copy')}</button>
                    ) : null}
                  </td>
                  <td><button type="button" className="toolbtn" aria-expanded={open===key}
                              onClick={()=>setOpen(open===key ? null : key)}>{tr('wallet.details')}</button></td>
                </tr>
                {open===key && <tr><td colSpan={7} style={{ whiteSpace:'normal' }}><TxDetails tx={tx} chains={state.sync?.chains} followed={followed} /></td></tr>}
                </React.Fragment>
              ); })}
            </tbody>
          </table>
        </Card>
      )}
      <WordHelp words={historyWords()} />
    </div>
  );
}

// ── QR code (encodeQR is in qr-encode.js) ────────────────────────────────────

function QRCode({ text, size = 180 }) {
  const modules = React.useMemo(() => {
    try { return encodeQR(text); } catch { return null; }
  }, [text]);

  if (!modules) {
    return (
      <div style={{
        width: size, height: size, background: 'white',
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        borderRadius: 6, border: '1px solid var(--line-2)',
      }}>
        <div style={{ fontSize: 11, color: '#888', textAlign: 'center', padding: 8 }}>
          {tr('wallet.qrPlaceholder')}
        </div>
      </div>
    );
  }

  // One unit per module, with the four light modules around the code that a scanner needs.
  const side = modules.length + 8;
  const dark = modules.map((row, r) => row.map((d, c) => (d ? `M${c + 4} ${r + 4}h1v1h-1z` : '')).join('')).join('');
  return (
    <svg
      width={size} height={size}
      viewBox={`0 0 ${side} ${side}`}
      shapeRendering="crispEdges"
      style={{ background: 'white', borderRadius: 6, display: 'block' }}
      xmlns="http://www.w3.org/2000/svg"
    >
      <path d={dark} fill="black" />
    </svg>
  );
}

// ── Receive ───────────────────────────────────────────────────────────────────

function WalletReceive({ state, toast }) {
  const { items: accounts, selected } = useAccounts();
  const account = (accounts || []).find(a => a.id === selected);
  // The loaded wallet names the account it belongs to. A leftover address from the account
  // that was selected before is not shown (R-23).
  const addr = (!state.account || !selected || state.account === selected) ? (state.address || '') : '';
  const [copied, setCopied] = React.useState(false);

  const copyAddr = () => {
    copyText(addr);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
    toast(tr('wallet.receive.copied'), 'ok');
  };

  return (
    <div style={{ maxWidth:560 }}>
      <Card title={tr('wallet.receive.title')} sub={addr ? <Pill kind="ok">{tr('wallet.receive.verified')}</Pill> : <Pill>…</Pill>}>
        <div style={{ display:'flex', gap:24, alignItems:'flex-start' }}>

          {/* QR code */}
          <div style={{ flexShrink:0, display:'flex', flexDirection:'column', alignItems:'center', gap:8 }}>
            {addr
              ? <QRCode text={addr} size={164} />
              : <div className="empty-state" style={{ width:164, height:164, display:'flex', alignItems:'center', justifyContent:'center' }}>{tr('wallet.receive.none')}</div>}
            <div style={{ fontSize:10, color:'var(--fg-5)', textAlign:'center' }}>{tr('wallet.receive.scan')}</div>
          </div>

          {/* Address + actions */}
          <div style={{ flex:1, display:'flex', flexDirection:'column', gap:12 }}>
            <div>
              <div className="k-label" style={{ marginBottom:6 }}>{tr('wallet.receive.address')}{account ? ` · ${acctLabel(account)}` : ''}</div>
              <div className="addr" style={{ wordBreak:'break-all', lineHeight:1.5 }}>{addr || '—'}</div>
            </div>

            <div style={{ display:'flex', gap:8, flexWrap:'wrap' }}>
              <button
                className="toolbtn primary"
                onClick={copyAddr}
                disabled={!addr}
                style={{ gap:5 }}
              >
                <Icon name={copied ? 'ok' : 'copy'} size={12}/>
                {copied ? tr('common.copied') : tr('common.copyAddress')}
              </button>
              {/* Phase 4: biometric lock indicator (mobile only) */}
              {window.filamentMobile?.IS_MOBILE && (
                <BiometricBadge />
              )}
            </div>

            <div style={{
              background:'var(--bg-4)', border:'1px solid var(--line-2)',
              borderRadius:'var(--r-1)', padding:'10px 12px',
              fontSize:11, color:'var(--fg-3)', lineHeight:1.6,
            }}>
              {trRich('wallet.receive.note', {}, { b: c => <strong style={{color:'var(--fg-2)'}}>{c}</strong> })}
            </div>
          </div>
        </div>
      </Card>
    </div>
  );
}

// ── Mobile helpers (Phase 4) ──────────────────────────────────────────────────

// Shows a Face ID / fingerprint badge and lets the user authenticate to unlock
// the wallet on mobile.  On desktop this component renders nothing.
function BiometricBadge() {
  const [status, setStatus]   = React.useState(null); // { available, biometric_type }
  const [locked, setLocked]   = React.useState(true);
  const [busy,   setBusy]     = React.useState(false);

  React.useEffect(() => {
    const mobile = window.filamentMobile;
    if (!mobile?.IS_MOBILE) return;
    mobile.getBiometricStatus().then(s => setStatus(s));
  }, []);

  if (!status?.available) return null;

  const typeIcon = status.biometric_type?.includes('face') ? '👁' : '☝';

  async function authenticate() {
    const mobile = window.filamentMobile;
    if (!mobile) return;
    setBusy(true);
    try {
      const ok = await mobile.authenticateBiometric(tr('wallet.bio.prompt'));
      if (ok) setLocked(false);
    } catch (e) {
      if (e !== 'cancelled') console.warn('biometric error:', e);
    }
    setBusy(false);
  }

  return (
    <button
      className={`toolbtn${locked ? '' : ' primary'}`}
      onClick={authenticate}
      disabled={busy}
      title={locked ? tr('wallet.bio.hint') : tr('wallet.bio.unlockedHint')}
      style={{ gap:5 }}
    >
      {busy ? '…' : typeIcon} {locked ? tr('acct.unlock') : tr('wallet.bio.unlocked')}
    </button>
  );
}

// ── Send ──────────────────────────────────────────────────────────────────────

// Three presentational pieces. They only render what WalletSend hands them; fee fetch, validation and signing stay in WalletSend.
function WalletFeeField({ id, srcId, unit, value, onChange, source, estimate, onUseEstimate }) {
  const n = parseFloat(value);
  const atoms = value !== '' && Number.isFinite(n) ? Math.round(n * 1e8).toLocaleString('en-US') : null;
  const showEst = estimate != null && estimate !== value;
  const low = feeBelowEstimate(value, estimate);
  return (
    <div className="field">
      <label htmlFor={id} className="wsend-fee-label">
        {tr('send.fee', { unit })}
        {source && <span className="wsend-fee-src dim" id={srcId}>({source})</span>}
      </label>
      <input id={id} className="mono" type="number" min="0" step="0.00000001" inputMode="decimal"
        value={value} onChange={e=>onChange(e.target.value)}
        aria-describedby={[source && srcId, low && `${id}-low`].filter(Boolean).join(' ') || undefined} />
      {low && <div className="hint wsend-hint-warn" id={`${id}-low`} role="status">{tr('send.feeLow', { fee: estimate })}</div>}
      {(atoms !== null || showEst) && (
        <div className="wsend-fee-meta">
          {atoms !== null && <span className="hint wsend-fee-atoms">{tr('send.feeAtoms', { atoms })}</span>}
          {showEst && (
            <button type="button" className="toolbtn wsend-fee-est" onClick={()=>onUseEstimate()}>
              {tr('send.useEstimate', { fee: estimate })}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

// `unfollowed`: [{ shard_id, label }] shards the network has but Filament does not follow (L-UI-4); listed, not selectable.
function WalletChainPicker({ id, value, onChange, shardChains, beaconOnly, unfollowed = [], byChain = [], autoPick = null }) {
  const coins = key => { const c = byChain.find(x => x.key === String(key)); return c ? ` · ${fmtCoins(c.coins, 4, c.beacon ? 'Beacon Coin' : 'Shard Coin')}` : ''; };
  const noteId = id + '-note';
  return (
    <div className="field">
      <label htmlFor={id}>{tr('send.chain')}</label>
      <select id={id} value={value} onChange={e=>onChange(e.target.value)}
        aria-describedby={(beaconOnly || unfollowed.length > 0) ? noteId : undefined}>
        {!beaconOnly && <option value="auto">{tr('send.auto')}{autoPick != null ? ` · ${shardLabel(autoPick)}` : ''}</option>}
        <option value="beacon">{tr('common.beacon')}{coins('beacon')}</option>
        {(shardChains||[]).map(c=>(
          <option key={c.chain_id} value={c.chain_id-1}>{shardLabel(c.chain_id - 1)}{coins(c.chain_id - 1)}</option>
        ))}
        {unfollowed.map(u=>(
          <option key={'nf'+u.shard_id} value={'nf'+u.shard_id} disabled>{tr('send.notFollowed', { label: u.label })}</option>
        ))}
      </select>
      {beaconOnly && (
        <div className="hint wsend-hint-warn wsend-chain-note" id={noteId}>
          {trRich('send.beaconOnly')}
        </div>
      )}
      {!beaconOnly && unfollowed.length > 0 && (
        <div className="hint wsend-chain-note" id={noteId}>
          {trRich('send.unfollowedHint')}
        </div>
      )}
    </div>
  );
}

function SendErrorNote({ title, detail, hint, onDismiss }) {
  if (!title) return null;
  return (
    <div className="alert-banner bad wsend-err" role="alert">
      <div className="body wsend-err-body">
        <div className="wsend-err-title">{title}</div>
        {detail && <div className="mono wsend-err-detail">{detail}</div>}
        {hint && <div className="wsend-err-hint">{hint}</div>}
      </div>
      <button type="button" className="wsend-err-x" aria-label={tr('send.dismiss')} onClick={()=>onDismiss()}>
        <Icon name="close" size={12} />
      </button>
    </div>
  );
}

// L-UI-5: turn a failed send into a title, the server's own words and a next step. `res` comes from
// sendTransactionDetailed(): { error, status } (status 0 = the Filament service did not answer).
function describeSendFailure(res) {
  const status = res?.status || 0;
  const detail = trServer(res?.error);
  if (status === 0 && !detail) return { title: tr('server.offline'), hint: tr('send.err.offlineHint') };
  const problem = syncProblem(res?.problem);
  if (status === 503 && problem) return { title: tr('send.err.notReady'), detail: problem.detail || detail, hint: tr(problem.key, problem.vars) };
  if (status === 503) return { title: tr('send.err.notReady'), detail, hint: tr('send.err.notReadyHint') };
  const refusal = nodeRefusal(res?.error);
  if (refusal) {
    const vars = Object.fromEntries(Object.entries(refusal.vars).map(([k, v]) => [k, v.toLocaleString('en-US')]));
    if (refusal.kind === 'fee') vars.coins = (refusal.vars.min / 1e8).toFixed(8);
    return { title: tr(`send.refused.${refusal.kind}`), detail, hint: tr(`send.refused.${refusal.kind}Hint`, vars) };
  }
  if (detail) return { title: tr('send.err.rejected'), detail, hint: tr('send.err.rejectedHint') };
  return { title: tr('send.err.failed'), hint: tr('send.err.failedHint') };
}

/** Coins with every decimal that is not zero, at least four: 1 → 1.0000, 0.99998992 → 0.99998992. */
function coinsExact(n) { return n.toFixed(8).replace(/(\.\d{4}\d*?)0+$/, '$1'); }

/** What a scanned code asks to be paid: an invoice, or a plain address with an amount (`from_link`). Else null. */
function invoiceProofFor(to, invoice_id, f2f_pubkey_hex, amount) {
  if (invoice_id) return { to, invoice_id, f2f_pubkey_hex };
  return amount ? { to, from_link: true } : null;
}

function WalletSend({ state, toast, initialTo = '', initialAmount = '', initialShardId = 'auto',
                      initialInvoiceId = '', initialF2fKey = '' }) {
  const [to,        setTo]       = React.useState(initialTo);
  // The scanned invoice: its id, and the merchant's key when it has one (A6.3: a PaymentProof after inclusion).
  // Or `from_link`: a code with an amount but no invoice. `to` is its recipient: a payment to anyone else does not pay it.
  const [invoiceProof, setInvoiceProof] = React.useState(null);
  // SAM-11: optional short-address slot hint (payment output 0); `to` stays the full 64-hex address.
  const [shortSlot, setShortSlot] = React.useState('');
  const [amount,    setAmount]   = React.useState(initialAmount);
  const [fee,       setFee]      = React.useState('0.0001');
  const [shardId,   setShardId]  = React.useState(String(initialShardId));
  const [busy,      setBusy]     = React.useState(false);
  const [feeSource, setFeeSource]= React.useState('');
  const [estimate,  setEstimate] = React.useState(null);   // node's suggested fee, kept apart from what the user typed
  const [sendError, setSendError]= React.useState(null);   // { title, detail?, hint? } of the last failed send
  const contacts = useContacts();
  const [confirming, setConfirming] = React.useState(false);   // the address is not in the contacts: ask first
  const [repeat, setRepeat] = React.useState(null);   // 'invoice' | 'link': already paid from here, ask before paying again

  React.useEffect(() => {
    if (initialTo) setTo(initialTo);
    if (initialAmount) setAmount(initialAmount);
    if (initialShardId != null && initialShardId !== '') setShardId(String(initialShardId));
    setInvoiceProof(invoiceProofFor(initialTo, initialInvoiceId, initialF2fKey, initialAmount));
  }, [initialTo, initialAmount, initialShardId, initialInvoiceId, initialF2fKey]);

  // FA-5: load fee estimate from the Filament server (which queries Keystone fee_filter)
  React.useEffect(() => {
    if (!state._backendUrl) return;
    fetch(`${state._backendUrl}/wallet/fee?size_bytes=250`)
      .then(r => r.ok ? r.json() : null)
      .then(est => {
        if (est && est.atoms) {
          // Exact to the atom: five decimals rounded 1,008 atoms (the TX-12 floor for 250 bytes) down to 1,000.
          setFee((est.atoms / 1e8).toFixed(8));
          setEstimate((est.atoms / 1e8).toFixed(8));
          setFeeSource(est.source === 'keystone_fee_filter' ? 'send.feeFromNode' : 'send.feeDefault');
        }
      })
      .catch(() => {});
  }, [state._backendUrl]);

  const [sendNodes, setSendNodes] = React.useState([]);     // empty = every configured node
  const [nodeResults, setNodeResults] = React.useState(null);

  const [secretKey, setSecretKey] = React.useState('');
  const [signWith, setSignWith] = React.useState('key');     // watch-only account: 'key' | 'hardware'
  const { items: accounts, selected: activeId } = useAccounts();
  const account = (accounts || []).find(a => a.id === activeId) || null;
  const watchOnly = !!account?.watch_only;
  const [showKey, setShowKey] = React.useState(false);

  const isBeacon  = shardId === 'beacon';
  const shardChains = (state.chains||[]).filter(c=>!c.is_beacon);
  // L-UI-4: shards the network has at genesis (GET /network) that Filament does not follow, so they can be listed.
  const followedIds = new Set(shardChains.map(c => c.chain_id - 1));
  const unfollowed = Array.from({ length: state.network_info?.genesis_shard_count || 0 }, (_, k) => k)
    .filter(k => !followedIds.has(k)).map(k => ({ shard_id: k, label: shardLabel(k) }));
  const unit      = isBeacon ? 'Beacon Coin' : 'Shard Coin';
  const flight     = fundsInFlight(useSentList().sent, state.utxos);
  const byChain    = coinsByChain(flight.free);
  const allShards  = byChain.filter(c => !c.beacon).reduce((s, c) => s + c.coins, 0);
  const balanceKnown = (isBeacon ? state.beacon_balance : state.balance) != null;
  const amountNum = parseFloat(amount) || 0;
  const feeNum    = parseFloat(fee) || 0;
  const total     = (Math.round(amountNum * 1e8) + Math.round(feeNum * 1e8)) / 1e8;   // what is sent, in whole atoms
  const hasKey    = /^[0-9a-fA-F]{64}$/.test(secretKey.trim());
  // 'auto': the wallet picks the shard. The form then shows the largest balance one shard can pay from.
  const isAuto    = shardId === 'auto';
  const autoPick  = isAuto ? autoShard(byChain, total, [...followedIds]) : null;
  const payable   = byChain.filter(c => !c.beacon && followedIds.has(c.shard_id));
  const chosen    = byChain.find(c => c.key === (isAuto ? String(autoPick) : shardId));
  const balance   = chosen ? chosen.coins : isAuto ? payable.reduce((m, c) => Math.max(m, c.coins), 0) : 0;
  const sendShard = isBeacon ? 0 : isAuto ? autoPick : (parseInt(shardId) || 0);
  const shortSlotTrim = shortSlot.trim();
  const shortSlotNum = shortSlotTrim === '' ? null : Number(shortSlotTrim);
  const shortSlotOk = shortSlotTrim === ''
    || (Number.isInteger(shortSlotNum) && shortSlotNum >= 2 && shortSlotNum <= 32767);
  const why       = sendBlockReason({ to, amount: amountNum, fee: feeNum, available: balance, balanceKnown, slotOk: shortSlotOk,
                                      account, signWith, hasKey, auto: isAuto, allShards, held: isBeacon ? flight.beacon.held : flight.shard.held,
                                      maturing: isBeacon ? flight.beacon.maturing : flight.shard.maturing, beacon: isBeacon });
  const valid     = why == null && sendShard != null;   // no shard chosen: nothing is sent
  const payee     = payeeOf(to, contacts, accounts);
  // A payment cannot be taken back, so an address that is not in the contacts is confirmed first.
  const start     = () => (payee?.kind === 'unknown' ? setConfirming(true) : submit());

  // The local Filament service signs (with the account's key, or the one typed here for a watch-only account) and submits.
  const submit = async (payAgain = false) => {
    if (!valid) return;
    setBusy(true);
    setSendError(null);
    setNodeResults(null);
    if (state._backendUrl) {
      const res = await sendTransactionDetailed(to, Math.round(amountNum * 1e8), Math.round(feeNum * 1e8), sendShard, {
        beacon: isBeacon, keystones: sendNodes, ...(watchOnly ? { secret_key_hex: secretKey.trim() } : {}),
        ...(invoiceProof?.to === to ? { invoice_id: invoiceProof.invoice_id, f2f_pubkey_hex: invoiceProof.f2f_pubkey_hex, from_link: invoiceProof.from_link } : {}),
        pay_again: payAgain,
        ...(shortSlotNum != null ? { short_slot_id: shortSlotNum } : {}),
      });
      // Nothing was sent: ask. The typed key stays until the user answers.
      if (res?.repeat && !payAgain) { setRepeat(res.repeat); setBusy(false); return; }
      setSecretKey('');
      setNodeResults(res?.results || null);
      if (res?.txid) { toast(tr('send.submittedToast', { txid: shortHash(res.txid) }), 'ok'); if (res.hint_notice) toast(res.hint_notice, 'warn'); setTo(''); setAmount(''); setInvoiceProof(null); setShortSlot(''); }
      else {
        toast(selectedAccountId() !== 'main' ? tr('send.failedLockedToast') : tr('send.failedToast'), 'bad');
        setSendError(describeSendFailure(res));
      }
    } else {
      await new Promise(r => setTimeout(r, 1000));
      setNodeResults(sendNodes.length ? sendNodes.map(keystone => ({ keystone, ok: true })) : null);
      toast(tr('send.mockToast'), 'ok');
      setTo(''); setAmount(''); setShortSlot('');
    }
    setBusy(false);
  };

  // Presentation-only ids / derived flags
  const uid = React.useId();
  const ids = { to: `${uid}-to`, toH: `${uid}-to-h`, slot: `${uid}-slot`, slotH: `${uid}-slot-h`,
                amt: `${uid}-amt`, chain: `${uid}-chain`,
                fee: `${uid}-fee`, feeSrc: `${uid}-fee-src`, key: `${uid}-key`, keyH: `${uid}-key-h` };
  const toBad = to.length > 0 && to.length !== 64;
  const short = amountNum > 0 && total > balance;
  const keyHint = secretKey.length > 0 && !hasKey ? 'warn' : hasKey ? 'ok' : null;
  const maxAmount = Math.max(0, Math.round(balance * 1e8) - Math.round(feeNum * 1e8)) / 1e8;

  const scannedAmount = React.useRef(null);   // an amount that came from a scan, not typed
  const onScanned = async text => {
    const parsed = await parseScannedPaymentText(text);
    if (!parsed) return;
    if (parsed.to) setTo(parsed.to);
    // A code without an amount keeps what the user typed, but not the amount of an earlier scan.
    const before = scannedAmount.current;
    const next = parsed.amount_atoms ? atomsToCoinsText(parsed.amount_atoms) : null;
    setAmount(a => next ?? (a === before ? '' : a));
    scannedAmount.current = next;
    if (parsed.shard_id != null) setShardId(String(parsed.shard_id));
    setInvoiceProof(invoiceProofFor(parsed.to, parsed.invoice_id, parsed.f2f_pubkey_hex, parsed.amount_atoms));
  };

  return (
    <div className="wsend">
      <Card title={tr('send.title', { unit })}>
        <div className="wsend-stack">
          {/* 1. Recipient */}
          <div className="field">
            <label htmlFor={ids.to}>{tr('send.to')}</label>
            {contacts.length > 0 && (
              <datalist id="contact-addresses">
                {contacts.map(c => (
                  <option key={c.id} value={c.address_hex} label={c.name} />
                ))}
              </datalist>
            )}
            <div className="wsend-to-row">
              <input id={ids.to} className="mono wsend-to-input" value={to} onChange={e=>setTo(e.target.value)}
                placeholder={tr('send.toPlaceholder')}
                list={contacts.length > 0 ? 'contact-addresses' : undefined}
                autoComplete="off" spellCheck={false}
                aria-invalid={toBad || undefined} aria-describedby={toBad ? ids.toH : undefined} />
              <QRScanButton onScan={onScanned} />
              <NfcReadButton onRead={onScanned} />
            </div>
            {toBad && <div className="hint wsend-hint-warn" id={ids.toH}>{tr('send.toBad')}</div>}
            {contacts.length > 0 && (
              <select className="wsend-contact" aria-label={tr('send.contacts')} value={contacts.find(c => c.address_hex === to.trim().toLowerCase())?.address_hex || ''}
                onChange={e => { if (e.target.value) setTo(e.target.value); }}>
                <option value="">{tr('send.contacts')}</option>
                {contacts.map(c => <option key={c.id} value={c.address_hex}>{c.name} · {shortHash(c.address_hex)}</option>)}
              </select>
            )}
            {payee && <div className={`hint ${payee.kind === 'unknown' ? 'wsend-hint-warn' : 'wsend-hint-ok'}`} role="status">
              {tr(`send.payee.${payee.kind}`, { name: payee.name || '' })}</div>}
          </div>

          {/* 1b. Optional SAM short-address hint */}
          <div className="field">
            <label htmlFor={ids.slot}>{tr('send.slot')}</label>
            <input id={ids.slot} className="mono" inputMode="numeric" value={shortSlot}
              onChange={e => setShortSlot(e.target.value.replace(/[^\d]/g, ''))}
              placeholder="2–32767"
              aria-invalid={shortSlotTrim && !shortSlotOk ? true : undefined}
              aria-describedby={ids.slotH} />
            <div className="hint" id={ids.slotH}>
              {shortSlotTrim && !shortSlotOk
                ? tr('send.slotBad')
                : tr('send.slotHint')}
            </div>
          </div>

          {/* 2. Amount + chain */}
          <div className="field-grid wsend-grid2">
            <div className="field">
              <label htmlFor={ids.amt}>{tr('send.amount', { unit })}</label>
              <input id={ids.amt} className="mono" type="number" min="0" step="0.0001" inputMode="decimal"
                value={amount} onChange={e=>setAmount(e.target.value)} placeholder="0.0000" />
              {maxAmount > 0 && <button type="button" className="wsend-key-toggle" onClick={() => setAmount(maxAmount.toFixed(8).replace(/\.?0+$/, ''))}>{tr('send.max', { amount: maxAmount.toFixed(8).replace(/\.?0+$/, '') })}</button>}
            </div>
            <WalletChainPicker id={ids.chain} value={shardId} onChange={setShardId} byChain={byChain} autoPick={isAuto && total > 0 ? autoPick : null}
              shardChains={shardChains} beaconOnly={shardChains.length === 0} unfollowed={unfollowed} />
          </div>

          {/* 3. Fee */}
          <WalletFeeField id={ids.fee} srcId={ids.feeSrc} unit={unit} value={fee} onChange={setFee}
            source={feeSource && tr(feeSource)} estimate={estimate} onUseEstimate={() => setFee(estimate)} />

          {/* 4. Debit summary */}
          <dl className="summary-list wsend-summary" aria-label={tr('send.summary')}>
            <div className="summary-row wsend-row">
              <dt className="dim">{tr('send.amountRow')}</dt><dd className="mono">{coinsExact(amountNum)} {unit}</dd>
            </div>
            <div className="summary-row wsend-row">
              <dt className="dim">{tr('send.feeRow')}</dt><dd className="mono">{feeNum.toFixed(8).replace(/(\.\d{5}\d*?)0+$/, '$1')} {unit}</dd>
            </div>
            <div className={`summary-row wsend-row wsend-total${short ? ' is-short' : ''}`}>
              <dt>{tr('send.total')}</dt><dd className="mono">{coinsExact(total)} {unit}</dd>
            </div>
            <div className="summary-row wsend-row">
              <dt className="dim">{tr('send.available')}</dt><dd className="mono">{balanceKnown ? `${balance.toFixed(4)} ${unit}` : '—'}</dd>
            </div>
          </dl>


          {/* 5. A watch-only account has no key here: ask for it, for this payment only */}
          {watchOnly && <div className="field wsend-key">
            <div className="hint">{tr('send.watchOnly')}</div>
            <div className="acct-modes" role="tablist" aria-label={tr('send.signWith')}>
              {[['key', tr('send.with.key')], ['hardware', tr('send.with.hardware')]].map(([m, t]) => (
                <button key={m} type="button" role="tab" aria-selected={signWith === m} className={`acct-mode${signWith === m ? ' on' : ''}`} onClick={() => setSignWith(m)}>{t}</button>
              ))}
            </div>
            {signWith === 'hardware' ? <div className="hint">{tr('send.hardwareLater')}</div> : <>
            <div className="wsend-key-head">
              <label htmlFor={ids.key}>
                {tr('acct.key')}
              </label>
              <button type="button" className="wsend-key-toggle" onClick={()=>setShowKey(v=>!v)}
                aria-controls={ids.key} aria-pressed={showKey}
                aria-label={showKey ? tr('send.keyHideLabel') : tr('send.keyShowLabel')}>
                {showKey ? tr('send.hide') : tr('send.show')}
              </button>
            </div>
            <input
              id={ids.key}
              className="mono wsend-key-input"
              type={showKey ? 'text' : 'password'}
              value={secretKey}
              onChange={e=>setSecretKey(e.target.value)}
              placeholder={tr('send.keyPlaceholder')}
              autoComplete="off" spellCheck={false}
              aria-invalid={keyHint === 'warn' || undefined}
              aria-describedby={keyHint ? ids.keyH : undefined}
            />
            {keyHint === 'warn' && (
              <div className="hint wsend-hint-warn" id={ids.keyH}>{tr('send.keyBad')}</div>
            )}
            {keyHint === 'ok' && (
              <div className="hint wsend-hint-ok" id={ids.keyH}>{tr('send.keyReady')}</div>
            )}
            </>}
          </div>}

          <SendNodesAdvanced selected={sendNodes} onChange={setSendNodes} results={nodeResults} />

          {sendError && <SendErrorNote {...sendError} onDismiss={() => setSendError(null)} />}

          {/* 6. Primary action */}
          {why && !busy && <div className="hint wsend-hint-warn wsend-why" role="status">{tr(why)} {why === 'send.why.locked' && <UnlockButton account={account} toast={toast} />}</div>}
          <div className="wsend-actions">
              <button type="button" className="toolbtn primary wsend-cta" onClick={start} disabled={!valid || busy} aria-busy={busy}>
                {busy ? tr('send.sending') : <><Icon name="send" size={13}/> {tr('send.viaKeystone')}</>}
              </button>
          </div>
        </div>
      </Card>
      {confirming && <ConfirmPayeeDialog to={to.trim()} amount={`${coinsExact(amountNum)} ${unit}`} account={account} toast={toast}
        onClose={() => setConfirming(false)} onConfirmed={() => { setConfirming(false); submit(); }} />}
      {repeat && <PayAgainDialog kind={repeat} to={to.trim()} amount={`${coinsExact(amountNum)} ${unit}`}
        onClose={() => { setRepeat(null); setSecretKey(''); }} onConfirmed={() => { setRepeat(null); submit(true); }} />}
    </div>
  );
}

/** This invoice or link was already paid from here: pay it a second time only if the user wants that. */
function PayAgainDialog({ kind, to, amount, onClose, onConfirmed }) {
  return (
    <AcctDialog title={tr('send.again.title')} onClose={onClose}>
      <div className="ipp-form acct-form">
        <div className="hint wsend-hint-warn">{kind === 'invoice' ? tr('send.again.invoice', { amount }) : tr('send.again.link', { amount })}</div>
        <div className="addr mono" style={{ wordBreak:'break-all' }}>{to}</div>
        <div className="acct-dialog-actions">
          <button type="button" className="toolbtn primary" onClick={onClose}>{tr('common.cancel')}</button>
          <button type="button" className="toolbtn" onClick={onConfirmed}>{tr('send.again.send')}</button>
        </div>
      </div>
    </AcctDialog>
  );
}

/** Before paying an address that is not in the contacts: show it whole and, for an account with a key here, ask for its password. */
function ConfirmPayeeDialog({ to, amount, account, toast, onClose, onConfirmed }) {
  const [password, setPassword] = React.useState('');
  const [name, setName] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  // The main account has no password here, and a watch-only account's key was typed for this payment.
  const askPassword = asksPayeePassword(account);
  const go = async () => {
    setBusy(true); setError('');
    let result;
    try {
      result = await confirmUnknownPayee({
        account, password, name, to,
        unlock: (id, pw) => window.filamentAccounts.unlock(id, pw),
        addContact: (contact) => window.filamentContacts.addContact(contact),
      });
    } catch (e) { setError(trServer(e.message)); setPassword(''); setBusy(false); return; }
    if (result.saved) window.dispatchEvent(new Event('filament-contacts'));
    if (result.saveError) toast(tr('contact.addFailed', { error: trServer(result.saveError.message) }), 'bad');
    onConfirmed();
  };
  return (
    <AcctDialog title={tr('send.unknown.title')} onClose={onClose} busy={busy}>
      <div className="ipp-form acct-form">
        <div className="hint wsend-hint-warn">{tr('send.unknown.text', { amount })}</div>
        <div className="addr mono" style={{ wordBreak:'break-all' }}>{to}</div>
        <div className="field">
          <label htmlFor="payee-name">{tr('send.unknown.save')}</label>
          <input id="payee-name" autoComplete="off" maxLength={64} value={name} onChange={e => setName(e.target.value)} placeholder={tr('contact.namePlaceholder')} />
        </div>
        {askPassword && <AccountOfPassword id="payee-account" account={account} />}
        {askPassword && <div className="field">
          <label htmlFor="payee-password">{tr('acct.password')}</label>
          <input id="payee-password" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)}
                 onKeyDown={e => { if (e.key === 'Enter' && password && !busy) go(); }} />
        </div>}
        {error && <div role="alert" className="acct-error">{error}</div>}
        <div className="acct-dialog-actions">
          <button type="button" className="toolbtn" onClick={onClose} disabled={busy}>{tr('common.cancel')}</button>
          <button type="button" className="toolbtn primary" onClick={go} disabled={busy || (askPassword && !password)}>{busy ? tr('common.working') : tr('send.unknown.send')}</button>
        </div>
      </div>
    </AcctDialog>
  );
}

// ── PD-10: InvoiceQr — display a shisha: URI as a live QR code ───────────────
//
// Loads the shisha: URI for an invoice from the backend and renders it as a
// QR image.  The QR is refreshed whenever `b64Id` changes (new invoice or
// state update after confirmation / cancellation).

function InvoiceQr({ b64Id, size = 180 }) {
  const [uri, setUri] = React.useState(null);

  React.useEffect(() => {
    if (!b64Id) { setUri(null); return; }
    const inv = window.filamentInvoice;
    if (!inv) return;
    inv.getInvoiceQr(b64Id).then(u => setUri(u || null)).catch(() => setUri(null));
  }, [b64Id]);

  if (!uri) {
    return (
      <div style={{
        width: size, height: size,
        background: 'var(--bg-4)',
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        borderRadius: 6, border: '1px solid var(--line-2)',
      }}>
        <span style={{ fontSize: 11, color: 'var(--fg-5)' }}>{tr('common.loading')}</span>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
      <QRCode text={uri} size={size} />
      <div style={{ fontSize: 10, color: 'var(--fg-5)', textAlign: 'center' }}>{tr('inv.scanToPay')}</div>
    </div>
  );
}

// ── PD-12: ShareInvoiceSheet — QR + copy + native share ─────────────────────
//
// Shown as an overlay card when the user taps "Share" on an invoice.
// Renders the QR code, a one-tap copy-URI button, and (on mobile / Tauri) the
// native OS share sheet.

function ShareInvoiceSheet({ b64Id, uri, onClose }) {
  const [copied, setCopied] = React.useState(false);

  const copyUri = () => {
    copyText(uri);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const shareNative = async () => {
    if (navigator.share) {
      try {
        await navigator.share({ title: tr('inv.shareNativeTitle'), text: uri });
      } catch (e) {
        if (e.name !== 'AbortError') console.warn('share error:', e);
      }
    }
  };

  return (
    <div style={{
      position: 'fixed', inset: 0, zIndex: 1000,
      background: 'rgba(0,0,0,0.6)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
    }} onClick={onClose}>
      <div
        style={{
          background: 'var(--bg-2)', border: '1px solid var(--line-2)',
          borderRadius: 12, padding: 24, maxWidth: 340, width: '90%',
          display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 16,
        }}
        onClick={e => e.stopPropagation()}
      >
        <div style={{ fontWeight: 600, fontSize: 15, color: 'var(--fg-1)' }}>{tr('inv.shareTitle')}</div>

        {/* PD-10: invoice QR */}
        <InvoiceQr b64Id={b64Id} size={196} />

        {/* URI text */}
        <div style={{
          background: 'var(--bg-4)', borderRadius: 6, padding: '8px 10px',
          fontSize: 10, color: 'var(--fg-4)', wordBreak: 'break-all',
          lineHeight: 1.5, width: '100%',
        }}>
          {uri}
        </div>

        {/* Actions */}
        <div style={{ display: 'flex', gap: 8, width: '100%' }}>
          <button
            className={`toolbtn${copied ? ' primary' : ''}`}
            onClick={copyUri}
            style={{ flex: 1, justifyContent: 'center', gap: 5 }}
          >
            <Icon name={copied ? 'ok' : 'copy'} size={12}/>
            {copied ? tr('common.copied') : tr('inv.copyLink')}
          </button>
          {(typeof navigator !== 'undefined' && navigator.share) && (
            <button className="toolbtn primary" onClick={shareNative} style={{ flex: 1, justifyContent: 'center' }}>
              <Icon name="send" size={12}/> {tr('inv.share')}
            </button>
          )}
        </div>

        <button className="toolbtn" onClick={onClose} style={{ width: '100%', justifyContent: 'center' }}>
          {tr('common.close')}
        </button>
      </div>
    </div>
  );
}

// Invoice state string from the node (`Created`, `Shared`, `PaymentSent`, `Pending(n)`, `Confirmed`,
// `ReorgReverted`, `Expired`, `Archived`) → pill colour and short label.
function invoiceStateKind(st) {
  if (st === 'Confirmed') return 'ok';
  if (st === 'ReorgReverted') return 'bad';
  if (st === 'Expired' || st === 'Archived') return '';
  if (st && st.startsWith('Pending')) return 'acc';
  return 'warn';
}
function invoiceStateLabel(st) {
  if (!st) return '—';
  // W-8: Pending(n) is "in block · N confirmations", not a single pending bucket.
  const m = st.match(/^Pending\((\d+)\)$/);
  if (m) {
    const n = Number(m[1]);
    if (n <= 1) return n === 0 ? tr('tx.inBlock') : tr('tx.inBlockConf', { n });
    return trn('tx.confirmations', n);
  }
  if (['Created', 'Shared', 'PaymentSent', 'Confirmed', 'ReorgReverted', 'Expired', 'Archived'].includes(st)) return tr(`inv.state.${st}`);
  return st.replace(/([a-z])([A-Z])/g, '$1 $2');
}

// ── PD-12: WalletInvoices — invoice list + create + share ─────────────────────
//
// Lists all invoices returned by `listInvoices()`.  Each row has a "Share"
// button that opens the `ShareInvoiceSheet` overlay with the QR code.
// A "New invoice" form allows creating payment requests.

function WalletInvoices({ state, toast }) {
  const beaconHeight = (state.chains || []).find(c => c.is_beacon)?.height;
  const [invoices,    setInvoices]    = React.useState([]);
  const [shareTarget, setShareTarget] = React.useState(null); // { b64Id, uri }
  const [creating,    setCreating]    = React.useState(false);
  const [form,        setForm]        = React.useState({
    amount: '', memo: '', expiryBlocks: '144', recipientLabel: '', recipientHex: '',
  });
  const [busy,        setBusy]        = React.useState(false);
  const [contacts,    setContacts]    = React.useState([]);
  const [suggestions, setSuggestions] = React.useState([]);
  const inv = window.filamentInvoice;

  React.useEffect(() => {
    if (!window.filamentContacts) return;
    window.filamentContacts.listContacts().then(cs => setContacts(cs || [])).catch(() => {});
  }, []);

  React.useEffect(() => {
    const q = (form.recipientLabel || '').trim().toLowerCase();
    if (!q) {
      setSuggestions([]);
      return;
    }
    setSuggestions(
      contacts.filter(c =>
        c.name.toLowerCase().includes(q) ||
        c.address_hex.toLowerCase().startsWith(q)
      ).slice(0, 8)
    );
  }, [form.recipientLabel, contacts]);

  const pickContact = (c) => {
    setForm(f => ({
      ...f,
      recipientLabel: c.name,
      recipientHex: c.address_hex,
    }));
    setSuggestions([]);
  };

  const reload = React.useCallback(() => {
    if (!inv) return;
    inv.listInvoices().then(uris => {
      if (!uris) return;
      // Each entry is a shisha: URI; parse b64id from `inv=` param
      const rows = uris.map(uri => {
        const m = uri.match(/[?&]inv=([^&]+)/);
        return { uri, b64Id: m ? m[1] : null };
      }).filter(r => r.b64Id);
      setInvoices(rows);
      // The list carries URIs only; the state and the confirmation assurance come from the detail.
      Promise.all(rows.map(r => inv.getInvoice(r.b64Id).catch(() => null))).then(details => {
        setInvoices(rows.map((r, i) => ({ ...r, detail: details[i] })));
      });
    }).catch(() => {});
  }, [inv]);

  React.useEffect(() => { reload(); }, [reload]);

  const createInvoice = async () => {
    if (!inv) return;
    setBusy(true);
    try {
      let recipientHex = form.recipientHex || state.address;
      if (form.recipientLabel && !form.recipientHex && window.filamentContacts) {
        const resolved = await window.filamentContacts.resolveContact(form.recipientLabel.trim());
        if (resolved?.address_hex) recipientHex = resolved.address_hex;
      }
      if (!recipientHex || recipientHex.length !== 64) {
        toast(tr('inv.badRecipient'), 'bad');
        setBusy(false);
        return;
      }
      const b64Id = await inv.createInvoice({
        recipient_hex:  recipientHex,
        amount_atoms:   Math.round(parseFloat(form.amount || '0') * 1e8),
        shard_id:       0,
        memo:           form.memo,
        expiry_blocks:  parseInt(form.expiryBlocks || '144'),
      });
      if (b64Id) {
        toast(tr('inv.created'), 'ok');
        setCreating(false);
        setForm({ amount: '', memo: '', expiryBlocks: '144', recipientLabel: '', recipientHex: '' });
        reload();
      } else {
        toast(tr(beaconHeight ? 'inv.createFailed' : 'inv.notSynced'), 'bad');
      }
    } catch (e) { toast(tr('inv.error', { error: trServer(e.message) }), 'bad'); }
    setBusy(false);
  };

  const cancelInvoice = async b64Id => {
    if (!inv) return;
    await inv.cancelInvoice(b64Id).catch(() => {});
    reload();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 640 }}>

      {/* Create new invoice */}
      <Card title={tr('inv.title')}>
        {!creating ? (
          <button className="toolbtn primary" onClick={() => setCreating(true)} style={{ gap: 5 }}>
            <Icon name="add" size={12}/> {tr('inv.new')}
          </button>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div className="field contact-autocomplete-wrap">
              <label>{tr('inv.recipient')}</label>
              <input
                placeholder={tr('inv.recipientPlaceholder')}
                value={form.recipientLabel}
                onChange={e => setForm(f => ({
                  ...f,
                  recipientLabel: e.target.value,
                  recipientHex: e.target.value.length === 64 && /^[0-9a-f]+$/i.test(e.target.value)
                    ? e.target.value.toLowerCase()
                    : '',
                }))}
                onBlur={async () => {
                  if (form.recipientHex || !form.recipientLabel.trim() || !window.filamentContacts) return;
                  const resolved = await window.filamentContacts.resolveContact(form.recipientLabel.trim()).catch(() => null);
                  if (resolved?.address_hex) {
                    setForm(f => ({ ...f, recipientHex: resolved.address_hex }));
                  }
                }}
              />
              {suggestions.length > 0 && (
                <div className="contact-autocomplete-list">
                  {suggestions.map(c => (
                    <div key={c.id} className="contact-autocomplete-item" onMouseDown={() => pickContact(c)}>
                      <strong>{c.name}</strong>
                      <div className="mono dim" style={{ fontSize: 10 }}>{shortHash(c.address_hex)}</div>
                    </div>
                  ))}
                </div>
              )}
              <div className="hint" style={{ fontSize: 11, marginTop: 4 }}>
                {form.recipientHex
                  ? tr('inv.payTo', { address: shortHash(form.recipientHex) })
                  : state.address
                    ? tr('inv.payToSelf', { address: shortHash(state.address) })
                    : tr('inv.addressLoading')}
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <div className="field">
                <label>{tr('send.amount', { unit: 'Shard Coin' })}</label>
                <input type="number" min="0" step="0.0001" placeholder="0.0000"
                  value={form.amount} onChange={e => setForm(f => ({ ...f, amount: e.target.value }))} />
              </div>
              <div className="field">
                <label>{tr('inv.expires')}</label>
                <input type="number" min="1" step="1"
                  value={form.expiryBlocks} onChange={e => setForm(f => ({ ...f, expiryBlocks: e.target.value }))} />
              </div>
            </div>
            <div className="field">
              <label>{tr('inv.memo')}</label>
              <input placeholder={tr('inv.memoPlaceholder')} value={form.memo}
                onChange={e => setForm(f => ({ ...f, memo: e.target.value }))} />
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="toolbtn primary" onClick={createInvoice} disabled={busy}
                style={{ flex: 1, justifyContent: 'center' }}>
                {busy ? tr('inv.creating') : <><Icon name="ok" size={12}/> {tr('inv.create')}</>}
              </button>
              <button className="toolbtn" onClick={() => setCreating(false)}>{tr('common.cancel')}</button>
            </div>
          </div>
        )}
      </Card>

      {/* Invoice list */}
      {invoices.length === 0 ? (
        <div style={{ color: 'var(--fg-4)', fontSize: 12, textAlign: 'center', padding: 24 }}>
          {tr('inv.none')}
        </div>
      ) : (
        <Card pad={0}>
          <table className="tbl">
            <thead>
              <tr>
                <th>{tr('inv.col.memo')}</th>
                <th>{tr('wallet.col.amount')}</th>
                <th style={{ width: 120 }}>{tr('inv.col.actions')}</th>
              </tr>
            </thead>
            <tbody>
              {invoices.map(({ uri, b64Id, detail }) => {
                const memoMatch  = uri.match(/[?&]memo=([^&]*)/);
                const amountMatch= uri.match(/[?&]amount=([^&]*)/);
                const memo   = memoMatch   ? decodeURIComponent(memoMatch[1].replace(/\+/g,' '))   : '';
                const atoms  = amountMatch ? parseInt(amountMatch[1]) : 0;
                return (
                  <tr key={b64Id}>
                    <td>
                      <div style={{ fontWeight: 500, fontSize: 13 }}>{memo || <span className="dim">{tr('inv.noMemo')}</span>}</div>
                      <div className="mono dim" style={{ fontSize: 10 }}>{b64Id}</div>
                      <InvoiceAssuranceRow detail={detail} />
                    </td>
                    <td className="mono">{atoms > 0 ? (atoms / 1e8).toFixed(4) + ' Shard Coin' : <span className="dim">{tr('inv.open')}</span>}</td>
                    <td>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button className="toolbtn primary" style={{ padding: '0 8px', height: 26, fontSize: 11 }}
                          onClick={() => setShareTarget({ b64Id, uri })}>
                          <Icon name="send" size={11}/> {tr('inv.share')}
                        </button>
                        <button className="toolbtn" style={{ padding: '0 6px', height: 26, fontSize: 11 }}
                          onClick={() => cancelInvoice(b64Id)}
                          title={tr('inv.cancelHint')}>
                          ✕
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Card>
      )}

      {/* PD-12: Share sheet overlay */}
      {shareTarget && (
        <ShareInvoiceSheet
          b64Id={shareTarget.b64Id}
          uri={shareTarget.uri}
          onClose={() => setShareTarget(null)}
        />
      )}
    </div>
  );
}

// ── UTXOs ─────────────────────────────────────────────────────────────────────

function WalletUTXOs({ state }) {
  const by = coinsByUnit(state.utxos);
  // Two units, two lists: a beacon coin is not a shard coin and their values are never added.
  return (
    <div style={{ display:'flex', flexDirection:'column', gap:28 }}>
      <WordHelp words={utxoWords()} />
      <UtxoSection title={tr('acct.shardCoins')} unit="Shard Coin" utxos={by.shard.utxos} total={by.shard.coins} />
      <UtxoSection title={tr('acct.beaconCoins')} unit="Beacon Coin" utxos={by.beacon.utxos} total={by.beacon.coins} beacon />
    </div>
  );
}

function UtxoSection({ title, unit, utxos, total, beacon }) {
  return (
    <section aria-label={title} style={{ display:'flex', flexDirection:'column', gap:14 }}>
      <h3 style={{ margin:0, fontSize:14 }}>{title}</h3>
      <div style={{ display:'flex', gap:12 }}>
        <KPI label={tr('wallet.utxoCount')} value={utxos.length} glyph={<Icon name="wallet" size={16}/>} />
        <KPI label={tr('wallet.utxoTotal')} value={fmtCoins(total, 4, unit)} accent="var(--accent)" />
      </div>
      {!beacon && utxos.length > 0 && (
        <div style={{ display:'flex', gap:8, flexWrap:'wrap' }} aria-label={tr('wallet.perChain')}>
          {coinsByChain(utxos).map(c => <Pill key={c.key}>{chainLabel(c.beacon, c.shard_id)} · {fmtCoins(c.coins, 4, unit)}</Pill>)}
        </div>
      )}
      <Card pad={0}>
        <table className="tbl">
          <thead>
            <tr><th>{tr('wallet.col.output')}</th>{!beacon && <th>{tr('wallet.col.shard')}</th>}<th>{tr(beacon ? 'wallet.col.amount' : 'wallet.col.value')}</th><th>{tr('wallet.col.block')}</th><th>{tr('wallet.col.confirmations')}</th><th>{tr('wallet.col.type')}</th></tr>
          </thead>
          <tbody>
            {utxos.length === 0 ? (
              <tr><td colSpan={beacon ? 5 : 6} style={{textAlign:'center',color:'var(--fg-4)',padding:24}}>{tr('wallet.noUtxos')}</td></tr>
            ) : utxos.map(u => (
              <tr key={`${u.beacon ? 'b' : u.shard_id}:${u.height}:${u.output_idx}`}>
                <td className="mono dim" style={{fontSize:10.5}}>{u.height}:{u.output_idx}</td>
                {!beacon && <td>{chainLabel(false, u.shard_id)}</td>}
                <td className="mono" style={{fontWeight:600}}>{u.value.toFixed(4)}</td>
                <td className="mono dim">#{u.height.toLocaleString()}</td>
                <td>
                  {u.confirmations < 6 ? <Pill kind="acc">{tr('wallet.conf', { n: u.confirmations })}</Pill>
                                       : <Pill kind="ok">{u.confirmations}+</Pill>}
                </td>
                <td>
                  {u.coinbase ? <Pill kind="acc">{tr('wallet.coinbase')}</Pill> : <Pill>{tr('wallet.normal')}</Pill>}
                  {u.matures_in > 0 && <Pill kind="warn">{tr('wallet.maturesIn', { n: u.matures_in })}</Pill>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </section>
  );
}
