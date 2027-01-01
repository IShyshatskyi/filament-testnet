// src/view-sent-tx.jsx — sent transactions, "Fix this transaction" drawer, targeted send nodes.
// Data: window.filamentSent (backend.jsx). Nothing renders against a node that does not offer it.

const SENT_REFRESH_MS = 15000;

function useSentList() {
  const account = useSelectedAccount();
  const [data, setData] = React.useState({ state: 'loading', sent: [], features: [], keystones: [] });
  const [bump, setBump] = React.useState(0);
  React.useEffect(() => {
    const api = window.filamentSent;
    let alive = true;
    const load = () => api.list().then(r => {
      if (!alive) return;
      if (r.ok) setData({ state: 'ready', sent: r.body.sent || [], features: r.body.features || [], keystones: r.body.keystones || [] });
      // A node without these routes answers 404; a failed refresh keeps the last list.
      else if (r.status === 404) setData({ state: 'unsupported', sent: [], features: [], keystones: [] });
    });
    load();
    const timer = setInterval(load, SENT_REFRESH_MS);
    return () => { alive = false; clearInterval(timer); };
  }, [account, bump]);
  return { ...data, reload: () => setBump(b => b + 1) };
}

/** The contact's name with the short address after it, or the short address alone. */
function PayeeName({ address }) {
  const name = contactName(useContacts(), address);
  return name ? <span title={address}><strong dir="auto">{name}</strong> <span className="dim">{shortHash(address)}</span></span> : <span title={address}>{shortHash(address)}</span>;
}

const sentCoins = tx => (tx.amount_atoms == null ? tr('common.notAvailable') : fmtCoins(tx.amount_atoms / 1e8, 4, tx.beacon ? 'Beacon Coin' : 'Shard Coin'));
const sentAtoms = v => (v == null ? tr('common.notAvailable') : tr('sent.atoms', { atoms: Number(v).toLocaleString('en-US') }));
const sentAgeOf = tx => sentAge(tx.created_at_ms ? (Date.now() - tx.created_at_ms) / 1000 : null);

function SentNodeResults({ results }) {
  if (!results?.length) return null;
  return (
    <ul className="stx-results" role="status" aria-live="polite" aria-label={tr('sent.results')}>
      {results.map(r => (
        <li className="stx-result" key={r.keystone}>
          <span className="stx-result-url mono">{r.keystone}</span>
          <Pill kind={r.ok ? 'ok' : 'bad'} style={{ textTransform:'none', letterSpacing:0 }}>
            {r.ok ? tr('sent.accepted') : tr('sent.refused', { error: trServer(r.error) || tr('common.notAvailable') })}
          </Pill>
        </li>
      ))}
    </ul>
  );
}

// `nodes`: [{ url, submitted?, ok? }]. `marks` shows what each node did with the original.
function SentNodePicker({ nodes, selected, onChange, marks, disabled }) {
  const [added, setAdded] = React.useState([]);
  const [url, setUrl] = React.useState('');
  const all = [...nodes, ...added.filter(a => !nodes.some(n => n.url === a.url))];
  const clean = normalizeNodeUrl(url);
  const add = () => {
    if (!clean) return;
    if (!all.some(n => n.url === clean)) setAdded(a => [...a, { url: clean, submitted: false }]);
    if (!selected.includes(clean)) onChange([...selected, clean]);
    setUrl('');
  };
  return (
    <div className="stx-node-picker">
      <div className="stx-node-list" role="group" aria-label={tr('sent.nodes')}>
        {all.map(n => (
          <label className="stx-node" key={n.url}>
            <input type="checkbox" checked={selected.includes(n.url)} disabled={disabled}
              onChange={() => onChange(selected.includes(n.url) ? selected.filter(u => u !== n.url) : [...selected, n.url])} />
            <span className="stx-node-url mono">{n.url}</span>
            {marks && n.submitted && n.ok && <span className="stx-node-mark accepted">{tr('sent.acceptedBefore')}</span>}
            {marks && n.submitted && !n.ok && <span className="stx-node-mark">{tr('sent.refusedBefore')}</span>}
            {marks && !n.submitted && <span className="stx-node-mark">{tr('sent.notTried')}</span>}
          </label>
        ))}
      </div>
      <div className="stx-add-node">
        <input className="stx-input mono" type="url" value={url} disabled={disabled} placeholder={tr('sent.addNodeUrl')}
          aria-label={tr('sent.addNodeUrl')} autoComplete="off" spellCheck={false}
          aria-invalid={(url.length > 0 && !clean) || undefined}
          onChange={e => setUrl(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); add(); } }} />
        <button type="button" className="toolbtn" onClick={add} disabled={disabled || !clean}>{tr('sent.add')}</button>
      </div>
    </div>
  );
}

function SentRebroadcast({ detail, onDone }) {
  const nodes = detail.stuck?.keystones || [];
  const [selected, setSelected] = React.useState(() => defaultRebroadcastNodes(nodes));
  const [results, setResults] = React.useState(null);
  const [error, setError] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const send = async () => {
    setBusy(true); setError(''); setResults(null);
    const r = await window.filamentSent.rebroadcast(detail.sent.txid, selected);
    setBusy(false);
    setResults(r.body?.results || null);
    if (!r.ok) setError(sentErrorText(r.body?.code, trServer(r.body?.error)));
    onDone();
  };
  return (
    <section className="stx-choice" aria-label={tr('sent.again.title')}>
      <h3>{tr('sent.again.title')}</h3>
      <p className="stx-choice-text">{tr('sent.again.text')}</p>
      {(detail.stuck?.actions || []).includes('replace') && <div className="stx-notice">{tr('sent.again.final')}</div>}
      <SentNodePicker nodes={nodes} selected={selected} onChange={setSelected} marks />
      <div className="stx-actions">
        <button type="button" className="toolbtn primary" onClick={send} disabled={busy || !selected.length}>{busy ? tr('send.sending') : tr('sent.again.submit')}</button>
      </div>
      {error && <div className="stx-error" role="alert">{error}</div>}
      <SentNodeResults results={results} />
    </section>
  );
}

function SentReplace({ detail, onDone }) {
  const id = React.useId();
  const stuck = detail.stuck || {};
  const nodes = stuck.keystones || [];
  const possible = (stuck.actions || []).includes('replace');
  const min = stuck.min_replacement_fee_atoms;
  const [feeText, setFeeText] = React.useState(String(stuck.suggested_fee_atoms ?? ''));
  const [selected, setSelected] = React.useState(() => defaultReplaceNodes(nodes, stuck.reasons));
  const [preview, setPreview] = React.useState(null);
  const [results, setResults] = React.useState(null);
  const [done, setDone] = React.useState(null);
  const [error, setError] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const fee = /^\d+$/.test(feeText) ? Number(feeText) : null;
  const tooLow = fee != null && min != null && fee < min;
  const locked = !possible || !!done;

  const run = async dryRun => {
    setBusy(true); setError(''); if (!dryRun) setResults(null);
    const r = await window.filamentSent.replace(detail.sent.txid, { fee_atoms: fee, keystones: selected, dry_run: dryRun });
    setBusy(false);
    if (!r.ok) {
      setPreview(null);
      setResults(r.body?.results || null);
      setError(sentErrorText(r.body?.code, trServer(r.body?.error), min));
    } else if (dryRun) {
      setPreview(r.body);
    } else {
      setDone(r.body.replacement || {});
      setResults(r.body.results || null);
    }
    if (!dryRun) onDone();
  };

  return (
    <section className="stx-choice" aria-label={tr('sent.replace.title')}>
      <h3>{tr('sent.replace.title')}</h3>
      <p className="stx-choice-text">{tr('sent.replace.text')}</p>
      {!possible && <p className="stx-disabled-note">{tr('sent.replace.notPossible')}</p>}
      {possible && <>
        <div className="field">
          <label htmlFor={`${id}-fee`}>{tr('sent.replace.fee')}</label>
          <input id={`${id}-fee`} className="mono" type="number" min={min} step="1" inputMode="numeric" value={feeText} disabled={locked}
            aria-invalid={tooLow || undefined}
            onChange={e => { setFeeText(e.target.value); setPreview(null); setError(''); }} />
          {tooLow && <div className="stx-inline-error" role="alert">{tr('sent.error.fee_min', { min })}</div>}
        </div>
        <table className="stx-compare" aria-label={tr('sent.replace.compare')}>
          <tbody>
            <tr><th scope="row">{tr('send.feeRow')}</th><td>{sentAtoms(detail.sent.fee_atoms)} {i18nDir() === 'rtl' ? '←' : '→'} {preview ? sentAtoms(preview.new_fee_atoms) : tr('sent.replace.previewToSee')}</td></tr>
            <tr><th scope="row">{tr('sent.replace.change')}</th><td>{sentAtoms(detail.sent.change_atoms)} {i18nDir() === 'rtl' ? '←' : '→'} {preview ? sentAtoms(preview.change_after_atoms) : tr('sent.replace.previewToSee')}</td></tr>
            <tr><th scope="row">{tr('sent.replace.payees')}</th>
              <td className={preview && !preview.payees_unchanged ? 'changed' : 'unchanged'}>{preview && !preview.payees_unchanged ? tr('sent.replace.changed') : tr('sent.replace.unchanged')}</td></tr>
          </tbody>
        </table>
        <SentNodePicker nodes={nodes} selected={selected} onChange={setSelected} marks disabled={locked} />
        <div className="stx-notice">{tr('sent.replace.notice')}</div>
        {!selected.length && !done && <p className="stx-disabled-note">{tr('sent.replace.choose')}</p>}
        {preview?.warnings?.map(w => <p className="stx-choice-text" key={w}>{w}</p>)}
        <div className="stx-actions">
          <button type="button" className="toolbtn" onClick={() => run(true)} disabled={busy || locked || fee == null || tooLow}>{tr('sent.replace.preview')}</button>
          <button type="button" className="toolbtn primary" onClick={() => run(false)}
            disabled={busy || locked || tooLow || !canReplaceNow({ preview, fee, selected })}>{tr('sent.replace.submit')}</button>
        </div>
      </>}
      {done && <div className="stx-done" role="status">{trRich('sent.replace.done', { txid: done.txid ? shortHash(done.txid) : tr('common.notAvailable') })}</div>}
      {error && <div className="stx-error" role="alert">{error}</div>}
      <SentNodeResults results={results} />
    </section>
  );
}

function SentFixDrawer({ txid, onClose, onChanged }) {
  const panelRef = React.useRef(null);
  const closeRef = React.useRef(null);
  const [detail, setDetail] = React.useState(null);
  const [error, setError] = React.useState('');

  React.useEffect(() => {
    let alive = true;
    window.filamentSent.detail(txid).then(r => {
      if (!alive) return;
      if (r.ok) setDetail(r.body); else setError(sentErrorText(r.body?.code, trServer(r.body?.error)));
    });
    return () => { alive = false; };
  }, [txid]);

  React.useEffect(() => {
    const previous = document.activeElement;
    closeRef.current?.focus();
    const onKey = e => {
      if (e.key === 'Escape') { e.preventDefault(); onClose(); return; }
      if (e.key !== 'Tab') return;
      const items = panelRef.current?.querySelectorAll('button:not(:disabled), input:not(:disabled)');
      if (!items?.length) return;
      const first = items[0], last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('keydown', onKey); previous?.focus?.(); };
  }, []);

  const tx = detail?.sent;
  const has = feature => (detail?.stuck?.actions || []).includes(feature);
  return (
    <div className="stx-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <aside className="stx-drawer" ref={panelRef} role="dialog" aria-modal="true" aria-labelledby="stx-drawer-title">
        <div className="stx-drawer-head">
          <h2 id="stx-drawer-title">{tr('sent.fix.title')}</h2>
          <button type="button" className="toolbtn" ref={closeRef} onClick={onClose} aria-label={tr('common.close')}>×</button>
        </div>
        {error && <div className="stx-error" role="alert">{error}</div>}
        {!detail && !error && <p className="stx-choice-text">{tr('common.loading')}</p>}
        {tx && <>
          <dl className="stx-summary">
            <div><dt>{tr('sent.col.tx')}</dt><dd><span className="mono">{shortHash(tx.txid)}</span> <CopyButton text={tx.txid} aria-label={tr('sent.copyTxid')} /></dd></div>
            <div><dt>{tr('sent.col.to')}</dt><dd className="mono"><PayeeName address={tx.to} /></dd></div>
            <div><dt>{tr('wallet.col.amount')}</dt><dd className="mono">{sentCoins(tx)}</dd></div>
            <div><dt>{tr('send.feeRow')}</dt><dd>{sentAtoms(tx.fee_atoms)}</dd></div>
            <div><dt>{tr('sent.col.age')}</dt><dd>{sentAgeOf(tx)}</dd></div>
          </dl>
          {detail.hint && <p className="stx-hint">{trServer(detail.hint)}</p>}
          <ul className="stx-reasons" aria-label={tr('sent.fix.reasons')}>
            {(detail.stuck?.reasons || []).map(r => <li key={r}>{sentReasonText(r, detail.stuck?.age_secs)}</li>)}
          </ul>
          {!detail.stuck?.is_stuck && <p className="stx-choice-text">{tr('sent.fix.notStuck')}</p>}
          {detail.stuck?.is_stuck && has('rebroadcast') && <SentRebroadcast detail={detail} onDone={onChanged} />}
          {detail.stuck?.is_stuck && <SentReplace detail={detail} onDone={onChanged} />}
        </>}
      </aside>
    </div>
  );
}

function SentRow({ tx, onFix }) {
  const [note, setNote] = React.useState('');
  const stage = sentStage(tx.stage);
  const say = text => { setNote(text); setTimeout(() => setNote(''), 2000); };
  const copySigned = async () => {
    const r = await window.filamentSent.hex(tx.txid);
    if (r.ok && r.body?.tx_hex) { copyText(r.body.tx_hex); say(tr('sent.signedCopied')); }
    else say(tr('sent.signedMissing'));
  };
  return (
    <tr className={tx.stage === 'stuck' ? 'stx-stuck-row' : ''}>
      <td className="mono">{shortHash(tx.txid)}
        {tx.replaces && <div className="stx-replaces">{tr('sent.replaces', { txid: shortHash(tx.replaces) })}</div>}</td>
      <td className="mono"><PayeeName address={tx.to} /></td>
      <td className="mono">{sentCoins(tx)}</td>
      <td className="dim">{sentAtoms(tx.fee_atoms)}</td>
      <td className="dim">{sentAgeOf(tx)}</td>
      <td><Pill kind={stage.kind}>{stage.label}</Pill></td>
      <td className="stx-row-actions">
        {tx.stage === 'stuck' && <button type="button" className="toolbtn primary" onClick={() => onFix(tx.txid)}>{tr('sent.fix')}</button>}
        <button type="button" className="toolbtn" onClick={copySigned} title={tr('sent.copySignedHint')}>{tr('sent.copySigned')}</button>
        <CopyButton text={tx.txid} label={tr('sent.txid')} aria-label={tr('sent.copyTxid')} />
        <span className="stx-note" role="status">{note}</span>
      </td>
    </tr>
  );
}

// Shown at the top of Wallet → History.
function SentTransactions() {
  const list = useSentList();
  const [fixing, setFixing] = React.useState(null);
  if (list.state !== 'ready' || !list.sent.length) return null;
  return (
    <>
      <Card title={tr('sent.title')} right={window.filamentSent.mock ? <Pill>{tr('sent.mock')}</Pill> : null} pad={0}>
        <table className="tbl">
          <thead><tr><th>{tr('sent.col.tx')}</th><th>{tr('sent.col.to')}</th><th>{tr('wallet.col.amount')}</th><th>{tr('send.feeRow')}</th><th>{tr('sent.col.age')}</th><th>{tr('sent.col.stage')}</th><th>{tr('inv.col.actions')}</th></tr></thead>
          <tbody>{list.sent.map(tx => <SentRow key={tx.txid} tx={tx} onFix={setFixing} />)}</tbody>
        </table>
      </Card>
      {fixing && <SentFixDrawer txid={fixing} onClose={() => setFixing(null)} onChanged={list.reload} />}
    </>
  );
}

// Send tab, advanced: only against a node that restricts a send to the listed Keystones. A node that
// does not would ignore the list and use all of them, so the control must not be shown for it.
function SendNodesAdvanced({ selected, onChange, results }) {
  const list = useSentList();
  if (list.state !== 'ready' || !list.features.includes('targeted')) return null;
  return (
    <>
      <details className="stx-advanced">
        <summary>{selected.length ? tr('sent.onlyCount', { n: selected.length }) : tr('sent.only')}</summary>
        <div className="stx-advanced-body">
          <p className="stx-choice-text">{tr('sent.onlyHint')}</p>
          <SentNodePicker nodes={list.keystones.map(url => ({ url }))} selected={selected} onChange={onChange} />
        </div>
      </details>
      <SentNodeResults results={results} />
    </>
  );
}
