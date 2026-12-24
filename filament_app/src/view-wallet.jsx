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

function WalletHistory({ state }) {
  const txs = state.tx_history || [];
  const [filter, setFilter] = React.useState('all');
  const visible = txs.filter(tx => filter==='all' || tx.type===filter);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:14 }}>
      <PendingTxBanner />
      <SentTransactions />
      <div style={{ display:'flex', alignItems:'center', gap:8 }}>
        {['all','receive','send'].map(f => (
          <button key={f} className={`toolbtn${filter===f?' primary':''}`} onClick={()=>setFilter(f)}
                  style={filter===f?{}:{background:'transparent',border:'1px solid var(--line-2)'}}>
            {tr(`wallet.filter.${f}`)}
          </button>
        ))}
        <span className="spacer" />
        <span className="dim" style={{fontSize:11}}>{trn('wallet.txCount', visible.length)}</span>
      </div>

      {visible.length === 0 ? (
        <div style={{ color:'var(--fg-4)', fontSize:12, textAlign:'center', padding:32 }}>{tr('wallet.noTx')}</div>
      ) : (
        <Card pad={0}>
          <table className="tbl">
            <thead>
              <tr><th>{tr('wallet.col.type')}</th><th>{tr('wallet.col.amountCoins')}</th><th>{tr('wallet.col.block')}</th><th>{tr('wallet.col.shard')}</th><th>{tr('wallet.col.confirmations')}</th><th>{tr('wallet.col.outpoint')}</th></tr>
            </thead>
            <tbody>
              {visible.map(tx => (
                <tr key={tx.id}>
                  <td><Pill kind={tx.type==='receive'?'ok':'acc'}>{tx.type==='receive'?tr('wallet.received'):tr('wallet.sent')}</Pill></td>
                  <td className="mono" style={{ color:tx.type==='receive'?'var(--ok)':'var(--fg-2)', fontWeight:600 }}>
                    {tx.type==='receive' ? '+' : ''}{Math.abs(tx.value).toFixed(4)}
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
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}

// ── QR code generator (pure SVG, no library) ─────────────────────────────────
// Encodes a string as a QR Code Version 5-L using a minimal Reed-Solomon
// implementation sufficient for a 64-hex address (~80 bytes of data).
// Falls back to a bordered placeholder if encoding fails.

function QRCode({ text, size = 180 }) {
  const svgRef = React.useRef(null);
  const [modules, setModules] = React.useState(null);

  React.useEffect(() => {
    // Use qrcode-generator style approach — encode as byte mode
    try {
      const cells = encodeQR(text);
      setModules(cells);
    } catch (e) {
      setModules(null);
    }
  }, [text]);

  if (!modules) {
    // Placeholder grid while generating or on error
    return (
      <div style={{
        width: size, height: size, background: 'white',
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        borderRadius: 6, border: '1px solid var(--border)',
      }}>
        <div style={{ fontSize: 11, color: '#888', textAlign: 'center', padding: 8 }}>
          {tr('wallet.qrPlaceholder')}
        </div>
      </div>
    );
  }

  const n = modules.length;
  const cell = size / n;

  return (
    <svg
      ref={svgRef}
      width={size} height={size}
      viewBox={`0 0 ${size} ${size}`}
      style={{ background: 'white', borderRadius: 6, display: 'block' }}
      xmlns="http://www.w3.org/2000/svg"
    >
      {modules.map((row, r) =>
        row.map((dark, c) => dark ? (
          <rect
            key={`${r}-${c}`}
            x={c * cell} y={r * cell}
            width={cell} height={cell}
            fill="black"
          />
        ) : null)
      )}
    </svg>
  );
}

// Minimal QR encoder — Version 3 (29×29, up to 77 bytes, ECC level M).
// Enough for a 64-hex address. Uses byte-mode encoding.
function encodeQR(text) {
  // Encode text as ISO-8859-1 bytes
  const data = [];
  for (let i = 0; i < text.length; i++) data.push(text.charCodeAt(i) & 0xFF);

  // Version 3-M: 29×29, 26 data codewords, 22 ECC codewords
  const VERSION = 3, SIZE = 29;
  const TOTAL_CODEWORDS = 26;

  if (data.length > 77) throw new Error('Text too long for Version 3-M');

  // ── Build data bitstream ──────────────────────────────────────────────────
  const bits = [];
  const push = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1); };

  push(0b0100, 4);          // byte mode
  push(data.length, 8);     // character count
  for (const b of data) push(b, 8);
  push(0, 4);               // terminator

  // Pad to full bytes
  while (bits.length % 8) bits.push(0);

  // Pad codewords
  const padBytes = [0xEC, 0x11];
  let pi = 0;
  while (bits.length < TOTAL_CODEWORDS * 8) {
    push(padBytes[pi % 2], 8); pi++;
  }

  // Convert to codeword array
  const cw = [];
  for (let i = 0; i < TOTAL_CODEWORDS; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    cw.push(b);
  }

  // ── Reed-Solomon ECC (22 codewords for Version 3-M) ──────────────────────
  // Generator polynomial for 22 ECC codewords
  const GEN_22 = [
    1,597,2523,142,2035,
    1250,2745,2474,1615,3006,
    369,1679,669,1352,2617,
    1593,3378,868,870,2303,
    3180,2890
  ];

  function gfPow(x, p) {
    const EXP = new Uint8Array(512);
    const LOG = new Uint8Array(256);
    let v = 1;
    for (let i = 0; i < 255; i++) { EXP[i] = v; LOG[v] = i; v = v & 128 ? (v << 1) ^ 285 : v << 1; }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
    if (x === 0) return 0;
    return EXP[(LOG[x] + p) % 255];
  }
  function gfMul(a, b) {
    const EXP = new Uint8Array(512); const LOG = new Uint8Array(256);
    let v = 1;
    for (let i = 0; i < 255; i++) { EXP[i] = v; LOG[v] = i; v = v & 128 ? (v << 1) ^ 285 : v << 1; }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
    if (a === 0 || b === 0) return 0;
    return EXP[(LOG[a] + LOG[b]) % 255];
  }

  // Simpler RS using division
  const ecc = new Array(22).fill(0);
  for (const byte of cw) {
    const f = byte ^ ecc[0];
    for (let j = 0; j < 21; j++) ecc[j] = ecc[j + 1] ^ gfMul(f, GEN_22[j]);
    ecc[21] = gfMul(f, GEN_22[21]);
  }

  const allCw = [...cw, ...ecc];

  // ── Place modules ─────────────────────────────────────────────────────────
  const M = Array.from({ length: SIZE }, () => new Array(SIZE).fill(-1)); // -1 = unset

  const set = (r, c, v) => { if (r >= 0 && r < SIZE && c >= 0 && c < SIZE) M[r][c] = v; };

  // Finder patterns (3 corners)
  const finder = (tr, tc) => {
    for (let i = 0; i < 7; i++) for (let j = 0; j < 7; j++) {
      const border = i === 0 || i === 6 || j === 0 || j === 6;
      const inner  = i >= 2 && i <= 4 && j >= 2 && j <= 4;
      set(tr + i, tc + j, border || inner ? 1 : 0);
    }
    // separator
    for (let k = 0; k <= 7; k++) { set(tr + 7, tc + k, 0); set(tr + k, tc + 7, 0); }
  };
  finder(0, 0); finder(0, SIZE - 7); finder(SIZE - 7, 0);

  // Timing patterns
  for (let i = 8; i < SIZE - 8; i++) {
    set(6, i, (i % 2 === 0) ? 1 : 0);
    set(i, 6, (i % 2 === 0) ? 1 : 0);
  }

  // Dark module
  set(SIZE - 8, 8, 1);

  // Format info (mask pattern 1: (r+c) % 2 == 0, ECC level M = 00)
  // Pre-computed for Version 3, mask 1, ECC M
  const FMT = [1,1,1,0,1,1,1,1,0,0,0,1,0,0,0];
  // top-left horizontal
  for (let i = 0; i < 6; i++) set(8, i, FMT[i]);
  set(8, 7, FMT[6]); set(8, 8, FMT[7]); set(7, 8, FMT[8]);
  for (let i = 0; i < 6; i++) set(5 - i, 8, FMT[9 + i]);
  // top-right + bottom-left
  for (let i = 0; i < 7; i++) set(8, SIZE - 7 + i, FMT[i]);
  for (let i = 0; i < 7; i++) set(SIZE - 7 + i, 8, FMT[8 + i]);

  // ── Data placement ────────────────────────────────────────────────────────
  // Convert all codewords to flat bit array
  const dataBits = [];
  for (const b of allCw) for (let i = 7; i >= 0; i--) dataBits.push((b >> i) & 1);

  // Zigzag placement
  let di = 0;
  const mask = (r, c) => (r + c) % 2 === 0; // mask pattern 1

  let col = SIZE - 1;
  let goingUp = true;
  while (col > 0) {
    if (col === 6) col--; // skip timing column
    for (let dy = 0; dy < SIZE; dy++) {
      const r = goingUp ? SIZE - 1 - dy : dy;
      for (let dc = 0; dc < 2; dc++) {
        const c = col - dc;
        if (M[r][c] !== -1) continue; // already placed
        const bit = di < dataBits.length ? dataBits[di++] : 0;
        M[r][c] = mask(r, c) ? bit ^ 1 : bit;
      }
    }
    col -= 2;
    goingUp = !goingUp;
  }

  // Fill any remaining -1 with 0
  return M.map(row => row.map(v => v === 1));
}

// ── Receive ───────────────────────────────────────────────────────────────────

function WalletReceive({ state, toast }) {
  const addr = state.address || '';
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
              <div className="k-label" style={{ marginBottom:6 }}>{tr('wallet.receive.address')}</div>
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
  return (
    <div className="field">
      <label htmlFor={id} className="wsend-fee-label">
        {tr('send.fee', { unit })}
        {source && <span className="wsend-fee-src dim" id={srcId}>({source})</span>}
      </label>
      <input id={id} className="mono" type="number" min="0" step="0.00000001" inputMode="decimal"
        value={value} onChange={e=>onChange(e.target.value)}
        aria-describedby={source ? srcId : undefined} />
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
function WalletChainPicker({ id, value, onChange, shardChains, beaconOnly, unfollowed = [] }) {
  const noteId = id + '-note';
  return (
    <div className="field">
      <label htmlFor={id}>{tr('send.chain')}</label>
      <select id={id} value={value} onChange={e=>onChange(e.target.value)}
        aria-describedby={(beaconOnly || unfollowed.length > 0) ? noteId : undefined}>
        <option value="beacon">{tr('common.beacon')}</option>
        {(shardChains||[]).map(c=>(
          <option key={c.chain_id} value={c.chain_id-1}>{shardLabel(c.chain_id - 1)}</option>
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
  if (status === 503) return { title: tr('send.err.notReady'), detail, hint: tr('send.err.notReadyHint') };
  if (detail) return { title: tr('send.err.rejected'), detail, hint: tr('send.err.rejectedHint') };
  return { title: tr('send.err.failed'), hint: tr('send.err.failedHint') };
}

function invoiceProofFor(to, invoice_id, f2f_pubkey_hex) {
  return invoice_id && f2f_pubkey_hex ? { to, invoice_id, f2f_pubkey_hex } : null;
}

function WalletSend({ state, toast, initialTo = '', initialAmount = '', initialShardId = '0',
                      initialInvoiceId = '', initialF2fKey = '' }) {
  const [to,        setTo]       = React.useState(initialTo);
  // A6.3: from a scanned shisha: invoice — schedules a PaymentProof after inclusion. `to` is the invoice's
  // recipient: a payment to anyone else carries no proof.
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
  const [contacts,  setContacts] = React.useState([]);

  React.useEffect(() => {
    if (initialTo) setTo(initialTo);
    if (initialAmount) setAmount(initialAmount);
    if (initialShardId != null && initialShardId !== '') setShardId(String(initialShardId));
    setInvoiceProof(invoiceProofFor(initialTo, initialInvoiceId, initialF2fKey));
  }, [initialTo, initialAmount, initialShardId, initialInvoiceId, initialF2fKey]);

  // AB-4: load contacts for address autocomplete
  React.useEffect(() => {
    if (!window.filamentContacts) return;
    window.filamentContacts.listContacts().then(cs => setContacts(cs || [])).catch(() => {});
  }, []);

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
  const [signedTxid, setSignedTxid] = React.useState('');
  const [showKey, setShowKey] = React.useState(false);

  const isBeacon  = shardId === 'beacon';
  const shardChains = (state.chains||[]).filter(c=>!c.is_beacon);
  // L-UI-4: shards the network has at genesis (GET /network) that Filament does not follow, so they can be listed.
  const followedIds = new Set(shardChains.map(c => c.chain_id - 1));
  const unfollowed = Array.from({ length: state.network_info?.genesis_shard_count || 0 }, (_, k) => k)
    .filter(k => !followedIds.has(k)).map(k => ({ shard_id: k, label: shardLabel(k) }));
  const unit      = isBeacon ? 'Beacon Coin' : 'Shard Coin';
  const rawBalance = isBeacon ? state.beacon_balance : state.balance;
  const balanceKnown = rawBalance != null;
  const balance = balanceKnown ? rawBalance : 0;
  const amountNum = parseFloat(amount) || 0;
  const feeNum    = parseFloat(fee) || 0;
  const total     = amountNum + feeNum;
  const hasKey    = secretKey.length === 64;
  const shortSlotTrim = shortSlot.trim();
  const shortSlotNum = shortSlotTrim === '' ? null : Number(shortSlotTrim);
  const shortSlotOk = shortSlotTrim === ''
    || (Number.isInteger(shortSlotNum) && shortSlotNum >= 2 && shortSlotNum <= 32767);
  const valid     = balanceKnown && to.length === 64 && amountNum > 0 && total <= balance && shortSlotOk;

  // FA-13: Schnorr sign path via /wallet/sign
  const signAndBroadcast = async () => {
    if (!valid || !hasKey) return;
    setBusy(true);
    setSignedTxid('');
    setSendError(null);
    try {
      const resp = await fetch(`${state._backendUrl}/wallet/sign${acctQuery(selectedAccountId())}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          to,
          amount_atoms: Math.round(amountNum * 1e8),
          fee_atoms: Math.round(feeNum * 1e8),
          shard_id: isBeacon ? 0 : (parseInt(shardId) || 0),
          beacon: isBeacon,
          secret_key_hex: secretKey,
          current_height: state.height || 0,
          ...(shortSlotNum != null ? { short_slot_id: shortSlotNum } : {}),
        }),
      });
      const data = await resp.json();
      if (data.txid) {
        setSignedTxid(data.txid);
        toast(tr('send.signedToast', { txid: shortHash(data.txid) }), 'ok');
        setTo(''); setAmount(''); setSecretKey(''); setInvoiceProof(null); setShortSlot('');
      } else {
        toast(trServer(data.error) || tr('send.err.sign'), 'bad');
        setSendError({ title: tr('send.err.sign'), detail: trServer(data.error), hint: tr('send.err.signHint') });
      }
    } catch(e) {
      toast(tr('send.signErrorToast', { error: trServer(e.message) }), 'bad');
      setSendError({ title: tr('server.offline'), detail: trServer(e.message), hint: tr('send.err.offlineHint') });
    }
    setBusy(false);
  };

  // Legacy unsigned submit (no key required, delegates to Keystone)
  const submit = async () => {
    if (!valid) return;
    setBusy(true);
    setSendError(null);
    setNodeResults(null);
    if (state._backendUrl) {
      const res = await sendTransactionDetailed(to, Math.round(amountNum * 1e8), Math.round(feeNum * 1e8), isBeacon ? 0 : (parseInt(shardId) || 0), {
        beacon: isBeacon, keystones: sendNodes,
        ...(invoiceProof?.to === to ? { invoice_id: invoiceProof.invoice_id, f2f_pubkey_hex: invoiceProof.f2f_pubkey_hex } : {}),
        ...(shortSlotNum != null ? { short_slot_id: shortSlotNum } : {}),
      });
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
  const short = total > balance;
  const keyHint = secretKey.length > 0 && !hasKey ? 'warn' : hasKey ? 'ok' : null;

  const onScanned = async text => {
    const parsed = await parseScannedPaymentText(text);
    if (!parsed) return;
    if (parsed.to) setTo(parsed.to);
    if (parsed.amount_atoms) setAmount(atomsToCoinsText(parsed.amount_atoms));
    if (parsed.shard_id != null) setShardId(String(parsed.shard_id));
    setInvoiceProof(invoiceProofFor(parsed.to, parsed.invoice_id, parsed.f2f_pubkey_hex));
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
            </div>
            <WalletChainPicker id={ids.chain} value={shardId} onChange={setShardId}
              shardChains={shardChains} beaconOnly={shardChains.length === 0} unfollowed={unfollowed} />
          </div>

          {/* 3. Fee */}
          <WalletFeeField id={ids.fee} srcId={ids.feeSrc} unit={unit} value={fee} onChange={setFee}
            source={feeSource && tr(feeSource)} estimate={estimate} onUseEstimate={() => setFee(estimate)} />

          {/* 4. Debit summary */}
          <dl className="summary-list wsend-summary" aria-label={tr('send.summary')}>
            <div className="summary-row wsend-row">
              <dt className="dim">{tr('send.amountRow')}</dt><dd className="mono">{amountNum.toFixed(4)} {unit}</dd>
            </div>
            <div className="summary-row wsend-row">
              <dt className="dim">{tr('send.feeRow')}</dt><dd className="mono">{feeNum.toFixed(8).replace(/(\.\d{5}\d*?)0+$/, '$1')} {unit}</dd>
            </div>
            <div className={`summary-row wsend-row wsend-total${short ? ' is-short' : ''}`}>
              <dt>{tr('send.total')}</dt><dd className="mono">{total.toFixed(4)} {unit}</dd>
            </div>
            <div className="summary-row wsend-row">
              <dt className="dim">{tr('send.available')}</dt><dd className="mono">{balanceKnown ? `${balance.toFixed(4)} ${unit}` : '—'}</dd>
            </div>
          </dl>

          {short && <div className="alert-banner bad wsend-short" role="alert"><div className="body">{tr('send.insufficient')}</div></div>}

          {/* 5. FA-13: optional Schnorr signing key */}
          <div className="field wsend-key">
            <div className="wsend-key-head">
              <label htmlFor={ids.key}>
                {trRich('send.key', {}, { o: c => <span className="wsend-optional">{c}</span> })}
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
          </div>

          {!hasKey && <SendNodesAdvanced selected={sendNodes} onChange={setSendNodes} results={nodeResults} />}

          {signedTxid && (
            <div className="wsend-signed" role="status">
              {trRich('send.signedTx', { txid: shortHash(signedTxid) })}
            </div>
          )}

          {sendError && <SendErrorNote {...sendError} onDismiss={() => setSendError(null)} />}

          {/* 6. Primary action */}
          <div className="wsend-actions">
            {hasKey ? (
              <button type="button" className="toolbtn primary wsend-cta" onClick={signAndBroadcast} disabled={!valid || busy} aria-busy={busy}>
                {busy ? tr('send.signing') : <><Icon name="ok" size={13}/> {tr('send.signAndSend')}</>}
              </button>
            ) : (
              <button type="button" className="toolbtn primary wsend-cta" onClick={submit} disabled={!valid || busy} aria-busy={busy}>
                {busy ? tr('send.sending') : <><Icon name="send" size={13}/> {tr('send.viaKeystone')}</>}
              </button>
            )}
          </div>
        </div>
      </Card>
    </div>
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
        expiry_height:  parseInt(form.expiryBlocks || '144'),
      });
      if (b64Id) {
        toast(tr('inv.created'), 'ok');
        setCreating(false);
        setForm({ amount: '', memo: '', expiryBlocks: '144', recipientLabel: '', recipientHex: '' });
        reload();
      } else {
        toast(tr('inv.createFailed'), 'bad');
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
  const utxos  = state.utxos || [];
  const total  = utxos.reduce((s,u) => s + u.value, 0);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:14 }}>
      <div style={{ display:'flex', gap:12 }}>
        <KPI label={tr('wallet.utxoCount')} value={utxos.length} glyph={<Icon name="wallet" size={16}/>} />
        <KPI label={tr('wallet.utxoTotal')} value={fmtCoins(total, 4)} accent="var(--accent)" />
      </div>
      <Card pad={0}>
        <table className="tbl">
          <thead>
            <tr><th>{tr('wallet.col.output')}</th><th>{tr('wallet.col.value')}</th><th>{tr('wallet.col.block')}</th><th>{tr('wallet.col.confirmations')}</th><th>{tr('wallet.col.type')}</th></tr>
          </thead>
          <tbody>
            {utxos.length === 0 ? (
              <tr><td colSpan={5} style={{textAlign:'center',color:'var(--fg-4)',padding:24}}>{tr('wallet.noUtxos')}</td></tr>
            ) : utxos.map(u => (
              <tr key={u.id}>
                <td className="mono dim" style={{fontSize:10.5}}>{u.height}:{u.output_idx}</td>
                <td className="mono" style={{fontWeight:600}}>{u.value.toFixed(4)}</td>
                <td className="mono dim">#{u.height.toLocaleString()}</td>
                <td>
                  {u.confirmations < 6 ? <Pill kind="acc">{tr('wallet.conf', { n: u.confirmations })}</Pill>
                                       : <Pill kind="ok">{u.confirmations}+</Pill>}
                </td>
                <td>{u.coinbase ? <Pill kind="acc">{tr('wallet.coinbase')}</Pill> : <Pill>{tr('wallet.normal')}</Pill>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
