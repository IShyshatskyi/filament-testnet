// src/view-proofs.jsx — TX inclusion proof verification + chain weight proof inspector
// The MMR peaks card is marked ILLUSTRATIVE: its hashes are placeholders.

// `#verify=<address>`: fills in the recipient of the check below, nothing else.
const verifyAddressOf = hash => /^#?verify=([0-9a-f]{64})(?:&|$)/.exec(hash || '')?.[1] ?? null;

function ViewProofs({ state, toast, verifyTo }) {
  const [tab, setTab] = React.useState('verify');
  const id = React.useId();
  const tabRefs = React.useRef([]);
  const tabs = [
    { id: 'verify', label: tr('proof.tab.verify') },
    { id: 'weight', label: tr('proof.tab.weight') },
    { id: 'batch', label: tr('proof.tab.batch') },
  ];
  const onTabKeyDown = (e, index) => {
    let next;
    const [forward, back] = i18nDir() === 'rtl' ? ['ArrowLeft', 'ArrowRight'] : ['ArrowRight', 'ArrowLeft'];
    if (e.key === forward) next = (index + 1) % tabs.length;
    else if (e.key === back) next = (index - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    else return;
    e.preventDefault();
    setTab(tabs[next].id);
    tabRefs.current[next]?.focus();
  };
  return (
    <div className="prf-view">
      <div className="tabs prf-tabs" role="tablist" aria-label={tr('proof.tabs')}>
        {tabs.map((t, index) => (
          <button type="button" key={t.id} id={`${id}-tab-${t.id}`}
            ref={el => { tabRefs.current[index] = el; }}
            className={`tab prf-tab ${tab === t.id ? 'active' : ''}`}
            role="tab" aria-selected={tab === t.id} aria-controls={`${id}-panel-${t.id}`}
            tabIndex={tab === t.id ? 0 : -1}
            onClick={() => setTab(t.id)} onKeyDown={e => onTabKeyDown(e, index)}>
            {t.label}
          </button>
        ))}
      </div>
      {tabs.map(t => (
        <div key={t.id} id={`${id}-panel-${t.id}`} role="tabpanel"
          aria-labelledby={`${id}-tab-${t.id}`} hidden={tab !== t.id}
          tabIndex={0} className="prf-panel">
          {tab === t.id && t.id === 'verify' && <ProofVerifyTx state={state} toast={toast} verifyTo={verifyTo} />}
          {tab === t.id && t.id === 'weight' && <ProofChainWeight state={state} />}
          {tab === t.id && t.id === 'batch' && <ProofBatch state={state} />}
        </div>
      ))}
    </div>
  );
}

// ── Output inclusion proof (B5) ───────────────────────────────────────────────
//
// Proofs here are positional (there is no txid index): the check names the output,
// shard + block height + output index. The node answers with a verdict that lists every
// step it checked, and says how strong the check was (`assurance`).

// Texts: proof.check.<name> in src/locales; a check the app does not know yet is shown by its name.
const proofCheckText = name => (`proof.check.${name}` in I18N_CATALOGS.en ? tr(`proof.check.${name}`) : name);

function ProofVerifyTx({ state, toast, verifyTo }) {
  const [shardId, setShardId] = React.useState('0');
  const [height,  setHeight]  = React.useState('');
  const [outIdx,  setOutIdx]  = React.useState('0');
  const [recipient, setRecipient] = React.useState(verifyTo || '');
  const [amount,  setAmount]  = React.useState('');
  const [result,  setResult]  = React.useState(null);
  const [busy,    setBusy]    = React.useState(false);
  const id = React.useId();

  const recipientOk = recipient === '' || /^(0x)?[0-9a-fA-F]{64}$/.test(recipient.trim());
  const ready = height !== '' && Number.isInteger(Number(height)) && Number(height) >= 0
    && Number.isInteger(Number(outIdx)) && Number(outIdx) >= 0 && recipientOk;

  const verify = async () => {
    if (!ready) return;
    setBusy(true); setResult(null);
    const req = {
      shard_id: parseInt(shardId, 10),
      height: parseInt(height, 10),
      output_idx: parseInt(outIdx, 10),
      recipient: recipient.trim() === '' ? null : recipient.trim().replace(/^0x/, ''),
      amount_atoms: amount === '' ? null : Math.round(parseFloat(amount) * 1e8),
    };
    let r;
    if (state._backendUrl) {
      r = await verifyTxInclusion(req);
      r = r || { error: tr('proof.noResponse') };
    } else {
      // mock: a plausible verdict, labelled as such by the page's mock banner
      await new Promise(res => setTimeout(res, 800));
      r = {
        valid: true, assurance: 'verified_chain', ...req,
        tx_merkle_root: randHash(0x8888, 32), recipient: req.recipient || randHash(0x7777, 32),
        value_atoms: 100_000_000, value_committed: true, keystones_asked: 2, keystones_agreeing: 2,
        checks: [
          { name: 'block_bound_to_verified_chain', ok: true },
          { name: 'path_reaches_tx_merkle_root', ok: true },
          { name: 'output_exists', ok: true },
          { name: 'value_committed', ok: true },
        ],
      };
    }
    setResult(r);
    setBusy(false);
    if (!r.error) toast(r.valid ? tr('proof.validToast') : tr('proof.notAcceptedToast'), r.valid ? 'ok' : 'bad');
  };

  const history = state.tx_history || [];

  return (
    <div className="prf-stack prf-verify">
      <Card title={tr('proof.verify.title')} right={<span className="dim prf-caption">{tr('proof.verify.sub')}</span>}>
        <div className="prf-vo-form">
          <fieldset className="prf-vo-group">
            <legend className="prf-vo-legend">{tr('proof.where')}</legend>
            <div className="prf-vo-grid prf-vo-where">
              <div className="field"><label htmlFor={`${id}-shard`}>{tr('proof.shard')}</label>
                <select id={`${id}-shard`} value={shardId} onChange={e=>setShardId(e.target.value)}>
                  {(state.chains||[]).filter(c=>!c.is_beacon).map(c=>(<option key={c.chain_id} value={c.chain_id - 1}>{chainLabel(c.is_beacon, c.chain_id - 1)}</option>))}
                </select></div>
              <div className="field"><label htmlFor={`${id}-height`}>{tr('ipp.fund.height')}</label>
                <input id={`${id}-height`} type="number" min="0" step="1" value={height} onChange={e=>setHeight(e.target.value)} placeholder={tr('proof.heightHolder')} /></div>
              <div className="field"><label htmlFor={`${id}-oidx`}>{tr('proof.outputIndex')}</label>
                <input id={`${id}-oidx`} type="number" min="0" step="1" value={outIdx} onChange={e=>setOutIdx(e.target.value)} /></div>
            </div>
          </fieldset>
          <fieldset className="prf-vo-group">
            <legend className="prf-vo-legend">{tr('proof.expect')}</legend>
            <div className="prf-vo-grid prf-vo-expect">
              <div className="field"><label htmlFor={`${id}-rcpt`}>{tr('proof.recipient')}</label>
                <input id={`${id}-rcpt`} value={recipient} onChange={e=>setRecipient(e.target.value)} placeholder={tr('proof.recipientHolder')} className="prf-txid prf-vo-recipient" aria-invalid={!recipientOk} />
                {!recipientOk && <div className="hint" role="alert">{tr('proof.recipientBad')}</div>}</div>
              <div className="field"><label htmlFor={`${id}-amt`}>{tr('proof.atLeast')}</label>
                <input id={`${id}-amt`} type="number" min="0" step="0.0001" value={amount} onChange={e=>setAmount(e.target.value)} placeholder="0.0000" /></div>
              <button type="button" className="toolbtn primary prf-vo-submit" onClick={verify} disabled={!ready || busy}>
                {busy ? tr('proof.verifying') : tr('proof.verify')}{!busy && <Icon name="shield" size={13}/>}</button>
            </div>
          </fieldset>
          {result?.error && (<div className="alert-banner bad prf-result" role="alert"><Icon name="info" size={16}/><div className="body prf-error"><span dir="auto">{trServer(result.error)}</span></div></div>)}
          {result && !result.error && (<>
            <div className={`prf-vo-verdict ${result.valid ? 'ok' : 'not-verified'}`} role="status" aria-live="polite">
              <Icon name={result.valid ? 'check' : 'info'} size={16}/>
              <div className="body"><div className="prf-vo-title">{result.valid ? tr('proof.verified') : tr('proof.notVerified')}</div>
                <div className="prf-vo-detail"><span dir="auto">{result.valid ? tr('proof.okDetail', { shard: shardLabel(result.shard_id), height: `#${result.height?.toLocaleString()}`, output: result.output_idx }) : (result.reason || tr('proof.notAccepted'))}</span></div></div>
              <Pill {...(result.valid ? { kind: 'ok' } : {})}>{result.valid ? tr('proof.valid') : tr('proof.invalid')}</Pill>
            </div>
            <div className="prf-vo-assurance"><span className="dim prf-vo-assurance-label">{tr('proof.strength')}</span>
              <AssurancePill assurance={result.assurance} />
              <span className="dim prf-vo-keystones">{tr('proof.keystones', { n: `${result.keystones_agreeing}/${result.keystones_asked}` })}</span></div>
            <ul className="prf-vo-checks" aria-label={tr('proof.checks')}>
              {(result.checks || []).map(c => (<li key={c.name} className={c.ok ? 'ok' : 'bad'}><span className="prf-vo-check-icon"><Icon name={c.ok ? 'check' : 'info'} size={12}/></span><span className="prf-vo-check-text">{proofCheckText(c.name)}</span></li>))}
            </ul>
            {result.valid && (<div className="prf-stats prf-vo-stats">
              <ProofStat label={tr('proof.pays')} value={result.value_atoms != null ? `${(result.value_atoms / 1e8).toFixed(4)} Shard Coin` : '—'} />
              <ProofStat label={tr('proof.committed')} value={result.value_committed ? tr('proof.committed.yes') : tr('proof.committed.no')} />
              <ProofStat label={tr('scan.recipient')} value={result.recipient ? shortHash(result.recipient, 8, 6) : '—'} />
              <ProofStat label={tr('proof.txRoot')} value={result.tx_merkle_root ? shortHash(result.tx_merkle_root, 8, 6) : '—'} /></div>)}
          </>)}
        </div>
      </Card>

      <Card title={tr('proof.history')}>
        {history.length === 0 ? (
          <div className="prf-empty">{tr('proof.history.none')}</div>
        ) : (
          <div className="prf-table-scroll">
            <table className="tbl prf-history">
              <thead><tr><th>{tr('proof.col.outpoint')}</th><th>{tr('proof.shard')}</th><th>{tr('proof.col.block')}</th><th>{tr('dash.status')}</th><th><span className="prf-sr-only">{tr('proof.col.action')}</span></th></tr></thead>
              <tbody>
                {history.slice(0,4).map(tx=>{
                  const created = tx.output_created_height ?? tx.height;
                  const oidx = tx.output_idx != null ? String(tx.output_idx) : '0';
                  const label = historyIdLabel(tx);
                  return (
                  <tr key={tx.id}>
                    <td className="mono dim prf-history-hash">{label}</td>
                    <td className="dim">{chainLabel(!!tx.beacon, tx.shard_id)}</td>
                    <td className="mono dim">{created != null ? `#${Number(created).toLocaleString()}` : '—'}</td>
                    <td><TxStagePill tx={tx} /></td>
                    <td><button type="button" className="toolbtn prf-use-btn"
                      aria-label={tr('proof.useLabel', { outpoint: label })}
                      disabled={tx.shard_id == null || created == null}
                      onClick={()=>{
                        setShardId(String(tx.shard_id||0));
                        setHeight(String(created));
                        setOutIdx(oidx);
                      }}>{tr('proof.use')}</button></td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <div className="hint prf-history-hint">{tr('proof.useHint')}</div>
      </Card>
    </div>
  );
}

function ProofStat({ label, value }) {
  return (<div><div className="k-label">{label}</div><div className="mono prf-stat-value">{value}</div></div>);
}

// ── Chain Weight Proof ─────────────────────────────────────────────────────────

function ProofChainWeight({ state }) {
  const { sync, chains } = state;
  const beacon = chains.find(c=>c.is_beacon);
  const id = React.useId();
  return (
    <div className="prf-stack">
      <div className="prf-kpis">
        <KPI label={tr('proof.confidence')} value={sync ? (sync.confidence*100).toFixed(4)+'%' : '—'} accent="var(--ok)" glyph={<Icon name="shield" size={18}/>} />
        <KPI label={tr('proof.samplesUsed')} value={sync ? `${sync.sample_count} / ${sync.sample_target}` : '—'} />
        <KPI label={tr('proof.size')} value={sync ? fmtBytes(sync.proof_bytes_rx||0) : '—'} />
        <KPI label={tr('proof.savedSpv')} value={sync ? fmtBytes(sync.spv_bytes_saved||0) : '—'} accent="var(--accent)" />
      </div>

      <Card title={tr('proof.weight.title')} right={<Pill kind="ok">{tr('proof.confidencePct', { percent: `${sync ? (sync.confidence*100).toFixed(2) : '—'}%` })}</Pill>}>
        <div className="prf-inspector-grid">
          <div>
            <div className="k-label">{tr('proof.beaconRoot')}</div>
            <div className="prf-copy-row"><div className="addr prf-hash">{beacon?.mmr_root}</div><CopyButton text={beacon?.mmr_root ?? ''} /></div>
          </div>
          <div>
            <div className="k-label">{tr('proof.beaconTip')}</div>
            <div className="prf-copy-row"><div className="addr prf-hash">{beacon?.tip_hash}</div><CopyButton text={beacon?.tip_hash ?? ''} /></div>
          </div>
        </div>
        <div className="prf-sample">
          <div className="k-label">{tr('proof.sample', { peaks: `32 B × ${sync?.peaks_count || 0}` })}</div>
          <pre className="proof-box prf-proof-box" dir="ltr">
{`mmr_root  : ${(beacon?.mmr_root || '').slice(0, 32)}…
peaks     : ${sync?.peaks_count || 0} × 32 B (${(sync?.peaks_count||0) * 32} B total)
samples   : ${sync?.sample_count || 0} / ${sync?.sample_target || 0}
verifier  : blake3(concat) → schnorr(root, tip)
last_ms   : ${sync?.last_proof_ms?.toFixed(1) ?? '—'}`}
          </pre>
        </div>
        <div className="prf-explainer">
          <div className="prf-prose">
            {trRich('proof.explain', {
              height: beacon?.height?.toLocaleString() ?? '—',
              samples: sync?.sample_count ?? '—',
              bytes: sync ? fmtBytes(sync.proof_bytes_rx ?? 0) : '—',
              full: sync ? fmtBytes(12_000_000) : '—',
              ratio: sync?.bandwidth_ratio ? `${(1/sync.bandwidth_ratio).toFixed(0)}×` : '—',
            }, {
              e: c => <strong className="prf-emphasis">{c}</strong>,
              a: c => <strong className="prf-accent">{c}</strong>,
              o: c => <strong className="prf-ok">{c}</strong>,
            })}
          </div>
        </div>
      </Card>

      <Card title={tr('proof.peaks')} right={<Pill kind="warn">{tr('proof.illustrative')}</Pill>}>
        <div className="prf-peaks" aria-describedby={`${id}-peaks-note`}>
          <p id={`${id}-peaks-note`} className="dim prf-peaks-note">{tr('proof.peaksNote')}</p>
          {Array.from({ length: sync?.peaks_count || 18 }, (_, i) => (
            <div key={i} className="prf-peak">
              <span className="prf-peak-height">h={17-i}</span>
              <span className="mono prf-peak-hash">{randHash(0xAAAA + i, 32)}</span>
              <span className="dim prf-peak-size" dir="ltr">32 B</span>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}

// ── Batch Proof ─────────────────────────────────────────────────────────────────

function ProofBatch({ state }) {
  const id = React.useId();
  return (
    <Card title={tr('proof.batch.title')} right={<Pill kind="acc">{tr('proof.batch.range')}</Pill>}>
      <div className="prf-batch-stack">
        <div className="prf-batch-prose">{tr('proof.batch.text')}</div>
        <div className="prf-inspector-grid prf-batch-grid">
          <div className="field"><label htmlFor={`${id}-from`}>{tr('proof.batch.from')}</label><input id={`${id}-from`} type="number" inputMode="numeric" defaultValue={134000} /></div>
          <div className="field"><label htmlFor={`${id}-to`}>{tr('proof.batch.to')}</label><input id={`${id}-to`} type="number" inputMode="numeric" defaultValue={134202} /></div>
        </div>
        <button type="button" className="toolbtn prf-batch-btn" disabled>
          <Icon name="shield" size={13}/> {tr('proof.batch.request')}</button>
      </div>
    </Card>
  );
}
