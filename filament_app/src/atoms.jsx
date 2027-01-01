// src/atoms.jsx — shared visual atoms for Filament

// ── Shard display numbering ─────────────────────────────────────────────────────
// Cross-app convention: shards display as 1-indexed ("Shard 1"
// for the first shard) — "Shard 0" reads as an inconvenient/confusing name to
// operators/users. This is a DISPLAY-ONLY convention. The real `shard_id`
// stays 0-indexed everywhere it actually matters (wire formats, tx data,
// chain_id domain separation). Only pass a real 0-indexed shard_id into
// these helpers — never a value already offset for display.
function shardLabel(shardId) { return tr('common.shard', { n: shardId + 1 }); }
function chainLabel(isBeacon, shardId) { return isBeacon ? tr('common.beacon') : shardLabel(shardId); }

// ── Toast ─────────────────────────────────────────────────────────────────────

function useToast() {
  const [toasts, setToasts] = React.useState([]);
  const toast = React.useCallback((msg, kind = 'ok') => {
    const id = Date.now() + Math.random();
    setToasts(prev => [...prev, { id, msg, kind }]);
    setTimeout(() => setToasts(prev => prev.filter(t => t.id !== id)), 3000);
  }, []);
  return [toasts, toast];
}

function ToastContainer({ toasts }) {
  if (!toasts.length) return null;
  return (
    <div style={{ position:'fixed', bottom:48, insetInlineEnd:16, zIndex:9999, display:'flex', flexDirection:'column', gap:6, pointerEvents:'none' }}>
      {toasts.map(t => {
        const color = t.kind==='bad' ? 'var(--bad)' : t.kind==='warn' ? 'var(--warn)' : 'var(--ok)';
        return (
          <div key={t.id} style={{ display:'flex', alignItems:'center', gap:8, padding:'8px 12px', borderRadius:'var(--r-1)', border:`1px solid ${color}`, background:'var(--bg-3)', fontSize:12, fontWeight:500, color, minWidth:200, maxWidth:320 }}>
            <span style={{ width:6, height:6, borderRadius:'50%', background:color, flexShrink:0 }} />
            <span dir="auto">{t.msg}</span>
          </div>
        );
      })}
    </div>
  );
}

window.useToast = useToast;
window.ToastContainer = ToastContainer;

// ── Cards ─────────────────────────────────────────────────────────────────────

const Card = ({ title, sub, right, children, style, pad = 14, className = '' }) => (
  <div className={`card ${className}`} style={style}>
    {(title || right) && (
      <div className="card-head" style={{ borderBottom:'1px solid var(--line-1)' }}>
        {title && <div className="title">{title}</div>}
        {sub && <div className="sub">{sub}</div>}
        {right && <div className="sub">{right}</div>}
      </div>
    )}
    <div className="card-body" style={pad !== 14 ? { padding:pad } : null}>{children}</div>
  </div>
);

const KPI = ({ label, value, sub, accent, glyph, primary = false }) => (
  <div className={`card ${primary ? 'kpi-primary' : ''}`} style={{ padding:'16px 18px', display:'flex', alignItems:'flex-start', justifyContent:'space-between', gap:14, flex:'1 1 200px', minWidth:200 }}>
    <div style={{ position:'relative', zIndex:1 }}>
      <div className="k-label">{label}</div>
      <div className="k-value" style={accent ? { color:accent } : null}><span dir="auto">{value}</span></div>
      {sub && <div className="k-sub">{sub}</div>}
    </div>
    {glyph && <div style={{ width:34, height:34, borderRadius:10, display:'flex', alignItems:'center', justifyContent:'center', background:accent ? `color-mix(in oklab, ${accent} 14%, transparent)` : 'rgba(var(--ink),.04)', color:accent||'var(--fg-3)', flexShrink:0, position:'relative', zIndex:1 }}>{glyph}</div>}
  </div>
);

const Pill = ({ kind='', children, style, title }) => (
  <span className={`pill ${kind}`} style={style} title={title}><span className="dot" />{children}</span>
);

// W-8: Filament used to collapse "in a block" and "N confirmations" into one
// PENDING label. Split them. The "confirmed" depth is Filament's `confirmation_depth` setting
// (GET /config, default 6); backend.jsx calls setTxConfirmedDepth() with it, so the label and the
// server's `tx_confirmed` event agree. Pure logic between the markers is tested by
// scripts/ui/test_tx_stage_labels.js.
// <tx-stage:begin>
let TX_CONFIRMED_DEPTH = 6;
function setTxConfirmedDepth(n) {
  const v = Math.floor(Number(n));
  TX_CONFIRMED_DEPTH = Number.isFinite(v) && v >= 1 ? v : 6;
}
/**
 * @param {{ confirmations?: number, height?: number|null, status?: string }} tx
 *   `status` comes from the SSE watch ('mempool' | 'pending' | 'confirmed' | 'left_block'); history rows have none.
 * @returns {{ kind: string, label: string, stage: 'unconfirmed'|'mempool'|'in_block'|'confirming'|'confirmed' }}
 */
function txConfirmationStage(tx, confirmedAt = TX_CONFIRMED_DEPTH) {
  const conf = Number(tx?.confirmations) || 0;
  const hasHeight = tx?.height != null;
  if (tx?.status === 'left_block') {
    // The watch saw it in a block and no longer does (possibly a reorg); the server keeps watching.
    return { kind: 'warn', label: tr('tx.leftBlock'), stage: 'unconfirmed' };
  }
  if (tx?.status === 'mempool') {
    return { kind: 'warn', label: tr('tx.mempool'), stage: 'mempool' };
  }
  if (!hasHeight && conf === 0 && tx?.status !== 'confirmed') {
    // Submitted but not seen anywhere yet (SSE `tx_pending` on submit has no height).
    if (tx?.status === 'pending') return { kind: 'warn', label: tr('tx.submitted'), stage: 'mempool' };
    // A wallet history row with no block and no confirmations: all we know is that it is not in a block.
    // It may be in a mempool, never relayed, or dropped after a reorg, so do not claim "In mempool".
    return { kind: 'warn', label: tr('tx.unconfirmed'), stage: 'unconfirmed' };
  }
  if (conf >= confirmedAt) {
    return { kind: 'ok', label: tr('tx.confirmed'), stage: 'confirmed' };
  }
  // In a block but not yet buried to confirmation_depth (W-8 split).
  if (conf <= 1) {
    return {
      kind: 'acc',
      label: conf <= 0 ? tr('tx.inBlock') : tr('tx.inBlockConf', { n: conf }),
      stage: 'in_block',
    };
  }
  return { kind: 'acc', label: trn('tx.confirmations', conf), stage: 'confirming' };
}
// <tx-stage:end>
function TxStagePill({ tx, confirmedAt = TX_CONFIRMED_DEPTH }) {
  const s = txConfirmationStage(tx, confirmedAt);
  return <Pill kind={s.kind}>{s.label}</Pill>;
}

// How strongly a Confirmed invoice was checked. `verified_chain`: the paying output was proved inside a
// block of the shard chain this app verified itself. `keystone_quorum`: no verified chain for that shard,
// the output was proved by several Keystones that agree. `keystone_tip`: depth counted from a Keystone's
// own tip report (weakest). null until the invoice is confirmed.
// Texts: inv.assure.<name> and inv.assure.<name>.hint in src/locales.
const ASSURANCE_KIND = { verified_chain: 'ok', keystone_quorum: 'warn', keystone_tip: 'bad' };
const AssurancePill = ({ assurance }) => {
  const id = React.useId();
  if (!(assurance in ASSURANCE_KIND)) return null;
  const hint = tr(`inv.assure.${assurance}.hint`);
  return (
    <span className={`inv-assurance-help ${assurance}`} tabIndex={0} aria-describedby={`${id}-assurance-description`}>
      <Pill kind={ASSURANCE_KIND[assurance]} title={hint}>{tr(`inv.assure.${assurance}`)}</Pill>
      <span id={`${id}-assurance-description`} className="inv-assurance-description">{hint}</span>
    </span>
  );
};

// State pill + (for Confirmed invoices) the assurance pill, or "Check not recorded" for older invoices.
function InvoiceAssuranceRow({ detail }) {
  const id = React.useId();
  if (!detail) return null;
  return (
    <div className="inv-assurance-row">
      <Pill kind={invoiceStateKind(detail.state)}>{invoiceStateLabel(detail.state)}</Pill>
      {detail.state === 'Confirmed' && (detail.assurance ? <AssurancePill assurance={detail.assurance} />
        : <span className="inv-assurance-help" tabIndex={0} aria-describedby={`${id}-unrecorded-description`}>
          <Pill kind="warn" title={tr('inv.assure.none.hint')}>{tr('inv.assure.none')}</Pill>
          <span id={`${id}-unrecorded-description`} className="inv-assurance-description">{tr('inv.assure.none.hint')}</span>
        </span>)}
    </div>
  );
}

const Sparkline = ({ data, color='var(--accent)', width=100, height=26, fill=true }) => {
  if (!data || data.length < 2) return null;
  const min=Math.min(...data), max=Math.max(...data), range=(max-min)||1;
  const step=width/(data.length-1);
  const points=data.map((v,i)=>`${(i*step).toFixed(1)},${(height-((v-min)/range)*(height-2)-1).toFixed(1)}`);
  const linePath='M '+points.join(' L ');
  const fillPath=linePath+` L ${width},${height} L 0,${height} Z`;
  return (
    <svg className="spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`}>
      {fill && <path d={fillPath} fill={color} opacity="0.12" />}
      <path d={linePath} fill="none" stroke={color} strokeWidth="1.4" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
};

// ── Formatters ─────────────────────────────────────────────────────────────────

// Coin units: Shard Coin on shards, Beacon Coin on the beacon. Default Shard Coin —
// Filament wallet send/receive/terminal paths are shard-only today.
function fmtCoins(v, decimals=4, unit='Shard Coin') {
  if (v == null) return '—';
  // Non-breaking space inside the unit so a coin name wraps as one word.
  return v.toFixed(decimals) + ' ' + unit.replace(/ /g, '\u00a0');
}
function fmtHeight(h) { return h == null ? '—' : h.toLocaleString(); }
function fmtAgo(secs) {
  if (secs < 5)    return tr('msg.time.now');
  if (secs < 60)   return tr('common.secondsAgo', { n: Math.round(secs) });
  if (secs < 3600) return tr('msg.time.minutes', { n: Math.floor(secs/60) });
  return tr('msg.time.hours', { n: Math.floor(secs/3600) });
}
function fmtBytes(b) {
  if (b < 1024)        return `${b} B`;
  if (b < 1_048_576)   return `${(b/1024).toFixed(1)} KB`;
  return `${(b/1_048_576).toFixed(2)} MB`;
}
function shortHash(h, head=6, tail=4) { return h ? h.slice(0,head)+'…'+h.slice(-tail) : '—'; }
/** F-IDX-1: indexer history has no txid — prefer `shard|created:idx` (or beacon|…). */
function outpointLabel(tx) {
  if (!tx) return null;
  if (tx.output_created_height == null || tx.output_idx == null) return null;
  return tx.beacon
    ? `beacon|${tx.output_created_height}:${tx.output_idx}`
    : `s${tx.shard_id ?? 0}|${tx.output_created_height}:${tx.output_idx}`;
}
/** Display id for a history row: outpoint when present, else short txid. */
function historyIdLabel(tx) {
  return outpointLabel(tx) || shortHash(tx?.txid);
}
/** Clipboard text for a history row (full outpoint or full txid). */
function historyIdCopyText(tx) {
  return outpointLabel(tx) || (tx?.txid || '');
}
function copyText(t) { navigator.clipboard?.writeText(t).catch(()=>{}); }

// A fixed word from the service ('genesis_only', 'in_progress'), by its text key. A word the app does not
// know yet is shown as received: 'new_state' → 'NEW STATE'.
function knownWord(key, word) {
  return key in I18N_CATALOGS.en ? tr(key) : String(word || '').replace(/_/g, ' ').toUpperCase();
}
function chainStatusText(s) { return knownWord(`app.sync.${s}`, s); }

function statusKind(s) {
  if (s === 'synced')   return 'ok';
  if (s === 'syncing')  return 'acc';
  if (s === 'bootstrapping') return 'warn';
  if (s === 'genesis_only') return 'warn';
  if (s === 'insufficient_peers') return 'warn';
  if (s === 'fork')     return 'fork';
  return '';
}

// ── Icons ─────────────────────────────────────────────────────────────────────

const Icon = ({ name, size=16 }) => {
  const s=size;
  const p={ width:s, height:s, viewBox:'0 0 16 16', fill:'none', stroke:'currentColor', strokeWidth:1.3, strokeLinecap:'round', strokeLinejoin:'round' };
  switch(name) {
    case 'dashboard': return <svg {...p}><rect x="2" y="2" width="5" height="6" rx="1"/><rect x="9" y="2" width="5" height="3" rx="1"/><rect x="2" y="10" width="5" height="4" rx="1"/><rect x="9" y="7" width="5" height="7" rx="1"/></svg>;
    case 'wallet':    return <svg {...p}><rect x="1.5" y="4.5" width="13" height="9" rx="1.5"/><path d="M1.5 7h13"/><circle cx="11.5" cy="10" r="1" fill="currentColor" stroke="none"/></svg>;
    case 'send':      return <svg {...p} className="ico-dir"><path d="M14 2L2 7l5 2 2 5z"/></svg>;
    case 'receive':   return <svg {...p}><path d="M8 2v10M4 8l4 4 4-4"/><path d="M2 14h12"/></svg>;
    case 'chains':    return <svg {...p}><circle cx="4" cy="4" r="2"/><circle cx="12" cy="4" r="2"/><circle cx="4" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><path d="M6 4h4M4 6v4M12 6v4M6 12h4"/></svg>;
    case 'shield':    return <svg {...p}><path d="M8 1.5L14 4v5c0 3-3 5-6 6C5 14 2 12 2 9V4z"/><path d="M5.5 8l2 2 3-3"/></svg>;
    case 'sync':      return <svg {...p}><path d="M2 8a6 6 0 0 1 10.5-4M14 8a6 6 0 0 1-10.5 4"/><path d="M12.5 1.5v2.5h-2.5M3.5 14.5v-2.5h2.5"/></svg>;
    case 'peers':     return <svg {...p}><circle cx="5" cy="5" r="2"/><circle cx="11" cy="5" r="2"/><path d="M1.5 13c.6-1.6 2-2.5 3.5-2.5S7.9 11.4 8.5 13"/><path d="M7.5 13c.6-1.6 2-2.5 3.5-2.5S13.9 11.4 14.5 13"/></svg>;
    case 'bell':      return <svg {...p}><path d="M3.5 12c1-1 1.5-2.5 1.5-4.5a3 3 0 0 1 6 0c0 2 .5 3.5 1.5 4.5z"/><path d="M6.5 13.5a1.5 1.5 0 0 0 3 0"/></svg>;
    case 'logs':      return <svg {...p}><rect x="2.5" y="2.5" width="11" height="11" rx="1.5"/><path d="M5 6h6M5 8.5h6M5 11h4"/></svg>;
    case 'settings':  return <svg {...p}><circle cx="8" cy="8" r="2"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4"/></svg>;
    case 'proofs':    return <svg {...p}><path d="M8 1.5L14 4v5c0 3-3 5-6 6C5 14 2 12 2 9V4z"/><path d="M5.5 8l2 2 3-3"/></svg>;
    case 'copy':      return <svg {...p}><rect x="5" y="5" width="8" height="9" rx="1"/><path d="M3 11V3h8"/></svg>;
    case 'check':     return <svg {...p}><path d="M3 8l3 3 7-7"/></svg>;
    case 'refresh':   return <svg {...p}><path d="M2 8a6 6 0 0 1 10.5-4M14 8a6 6 0 0 1-10.5 4"/><path d="M12.5 1.5v2.5h-2.5M3.5 14.5v-2.5h2.5"/></svg>;
    case 'search':    return <svg {...p}><circle cx="7" cy="7" r="4"/><path d="M10 10l3 3"/></svg>;
    case 'chevron':   return <svg {...p}><path d="M4 6l4 4 4-4"/></svg>;
    case 'arrow-up':  return <svg {...p}><path d="M8 12V4M4 7.5l4-4 4 4"/></svg>;
    case 'arrow-down':return <svg {...p}><path d="M8 4v8M4 8.5l4 4 4-4"/></svg>;
    case 'info':      return <svg {...p}><circle cx="8" cy="8" r="6"/><path d="M8 7v5M8 5.5v.5"/></svg>;
    case 'lock':      return <svg {...p}><rect x="4" y="7.5" width="8" height="6.5" rx="1"/><path d="M5.5 7.5V5.5a2.5 2.5 0 0 1 5 0v2"/></svg>;
    case 'hardware':  return <svg {...p}><rect x="2" y="4" width="12" height="8" rx="1.5"/><path d="M5 7v2M8 7v2M11 7v2"/></svg>;
    case 'external':  return <svg {...p}><path d="M6 3H3v10h10V10"/><path d="M9 3h4v4M13 3l-6 6"/></svg>;
    case 'plus':      return <svg {...p}><path d="M8 3v10M3 8h10"/></svg>;
    case 'arrow-right': return <svg {...p} className="ico-dir"><path d="M4 8h8M8.5 4.5l4 3.5-4 3.5"/></svg>;
    case 'spark':     return <svg {...p}><path d="M2 10l3-4 3 3 6-6"/></svg>;
    case 'alert':     return <svg {...p}><path d="M8 2.5L14.5 12H1.5z"/><path d="M8 6v3M8 10.5v.5"/></svg>;
    case 'fork':      return <svg {...p}><circle cx="5" cy="4" r="1.5" fill="currentColor" stroke="none"/><circle cx="11" cy="4" r="1.5" fill="currentColor" stroke="none"/><path d="M5 5.5v3M11 5.5v3M5 8.5h6"/></svg>;
    case 'sun':       return <svg {...p}><circle cx="8" cy="8" r="2.8"/><path d="M8 1.2v1.6M8 13.2v1.6M1.2 8h1.6M13.2 8h1.6M3.2 3.2l1.1 1.1M11.7 11.7l1.1 1.1M3.2 12.8l1.1-1.1M11.7 4.3l1.1-1.1"/></svg>;
    case 'moon':      return <svg {...p}><path d="M13.5 9.8A6 6 0 0 1 6.2 2.5a6 6 0 1 0 7.3 7.3z"/></svg>;
    case 'close':     return <svg {...p}><path d="M4 4l8 8M12 4l-8 8"/></svg>;
    default: return null;
  }
};

// ── CopyButton ────────────────────────────────────────────────────────────────

function CopyButton({ text, label=tr('common.copy'), ...rest }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <button {...rest} type="button" className="toolbtn" onClick={() => { copyText(text); setCopied(true); setTimeout(()=>setCopied(false),1500); }}
            style={{ gap:4 }}>
      <Icon name={copied?'check':'copy'} size={12}/>{copied?tr('common.copied'):label}
    </button>
  );
}

// ── SyncBadge ─────────────────────────────────────────────────────────────────

function SyncBadge({ sync }) {
  if (!sync || !sync.phase) return <Pill>…</Pill>;
  const kind = statusKind(sync.phase);
  const phase = ['synced', 'syncing', 'genesis_only'].includes(sync.phase) ? sync.phase : 'bootstrapping';
  return <Pill kind={kind}>{tr(`app.sync.${phase}`)}</Pill>;
}

// ── LanguageSelect ────────────────────────────────────────────────────────────

// In the top bar, the setup wizard and Settings. Each language is shown under its own name.
function LanguageSelect({ id }) {
  return (
    <select id={id} className="lang-select" value={currentLocale()} aria-label={tr('common.language')}
            onChange={e => setLocale(e.target.value)}>
      {I18N_LOCALES.map(l => <option key={l.id} value={l.id} lang={l.html}>{l.name}</option>)}
    </select>
  );
}

// ── ThemeToggle ───────────────────────────────────────────────────────────────

// In the top bar and the setup wizard. The icon shows the mode a click switches to.
function ThemeToggle() {
  const [theme, set] = React.useState(currentTheme);
  const next = theme === 'light' ? 'dark' : 'light';
  const label = tr(next === 'light' ? 'common.themeDay' : 'common.themeNight');
  return (
    <button type="button" className="toolbtn theme-toggle" title={label} aria-label={label}
            onClick={() => { setTheme(next); set(next); }}>
      <Icon name={next === 'light' ? 'sun' : 'moon'} size={14}/>
    </button>
  );
}

// ── Test network ──────────────────────────────────────────────────────────────

/** Small amber label next to the product name; nothing on mainnet or while the network is unknown. */
function TestNetworkBadge({ network }) {
  if (!isTestNetwork(network)) return null;
  return <span className="testnet-badge">{tr(/^testnet/i.test(network) ? 'testnet.badge' : 'testnet.badgeOther')}</span>;
}

/** The line above every screen that says so in words. */
function TestNetworkStrip({ network }) {
  if (!isTestNetwork(network)) return null;
  return (
    <div className="testnet-strip" role="note">
      <TestNetworkBadge network={network} />
      <span>{tr('testnet.strip', { network: networkDisplayName(network) })}</span>
    </div>
  );
}
