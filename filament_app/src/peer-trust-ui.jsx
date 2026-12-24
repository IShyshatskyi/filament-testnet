// src/peer-trust-ui.jsx — multi-node peer trust UI

function TrustKPI({ label, value, sub, tone = 'neutral', glyph }) {
  const toneClass = tone === 'neutral' ? '' : tone;
  return (
    <div className={`kpi ${toneClass}`.trim()}>
      <div className="kpi-head">
        {glyph && <span className="glyph">{glyph}</span>}
        <span className="k-label">{label}</span>
      </div>
      <div className="k-value"><span dir="auto">{value}</span></div>
      {sub && <div className="k-sub">{sub}</div>}
    </div>
  );
}

function InsufficientBanner({ connected, required, context }) {
  return (
    <div className="notice warn" role="status">
      <div className="n-icon"><Icon name="alert" size={16} /></div>
      <div className="n-body">
        <div className="n-title">{tr('trust.few')}</div>
        <div className="n-text">
          {trRich('trust.fewText', { connected, required })}{' '}
          {context === 'sync' ? tr('trust.fewSync') : tr('trust.fewPeers')}
        </div>
      </div>
    </div>
  );
}

function DisagreementBanner({ data, onDismiss, onInspect, escalation }) {
  const checking =
    escalation &&
    escalation.phase !== 'pow_checked' &&
    escalation.phase !== 'failed';
  const phaseKey = `trust.phase.${escalation?.phase}`;
  const phaseText = phaseKey in I18N_CATALOGS.en ? tr(phaseKey) : String(escalation?.phase || '').replace(/_/g, ' ');
  return (
    <div className="notice bad" role="alert">
      <div className="n-icon"><Icon name="fork" size={16} /></div>
      <div className="n-body">
        <div className="n-title">{tr('trust.disagree')}</div>
        <div className="n-text">
          {trRich('trust.disagreeText', { height: fmtHeight(data.at_height) })}
          {checking && (
            <span className="dim">
              {' '}{tr('trust.checking', { detail: `${phaseText}${escalation.reason ? `: ${escalation.reason}` : ''}` })}
            </span>
          )}
        </div>
        <div style={{ marginTop: 6, display: 'flex', gap: 12, flexWrap: 'wrap' }}>
          {data.reported_tips.map(t => (
            <div key={t.tip_hash} style={{ fontSize: 11, color: 'var(--fg-3)' }}>
              <span className="mono" style={{ color: 'var(--bad)' }}>{t.tip_hash}</span>
              <span className="dim"> · {tr('trust.weight', { weight: t.weight })} · {trn('app.peers', t.peers.length)}</span>
            </div>
          ))}
        </div>
      </div>
      {(onDismiss || onInspect) && (
        <div className="n-actions">
          {onInspect && (
            <button type="button" className="pill acc" style={{ cursor: 'pointer', border: 'none' }} onClick={onInspect}>{tr('trust.inspect')}</button>
          )}
          {onDismiss && (
            <button type="button" className="n-close" onClick={onDismiss} aria-label={tr('send.dismiss')}>
              <Icon name="close" size={14} />
            </button>
          )}
        </div>
      )}
    </div>
  );
}

function disagreementSignature(d) {
  if (!d) return null;
  const tips = d.reported_tips.map(t => t.tip_hash).sort().join('|');
  return `h${d.at_height}:${tips}`;
}

function minorityPeers(d) {
  if (!d?.reported_tips?.length) return new Set();
  const minority = [...d.reported_tips].sort((a, b) => a.peers.length - b.peers.length)[0];
  return new Set(minority?.peers ?? []);
}

const DISMISS_STORAGE_KEY = 'filament.peerDisagreement.dismissed';

function useDisagreementDismissed(signature) {
  const [dismissedSig, setDismissedSig] = React.useState(null);

  React.useEffect(() => {
    if (typeof window === 'undefined') return;
    try {
      setDismissedSig(window.localStorage.getItem(DISMISS_STORAGE_KEY));
    } catch { /* private mode */ }
  }, []);

  const dismiss = React.useCallback(() => {
    if (!signature) return;
    setDismissedSig(signature);
    try {
      window.localStorage.setItem(DISMISS_STORAGE_KEY, signature);
    } catch { /* ignore */ }
  }, [signature]);

  const dismissed = signature !== null && dismissedSig === signature;
  return [dismissed, dismiss];
}

function normalizePeerDisagreement(raw) {
  if (!raw) return null;
  const verified = raw.verified_peers || [];
  if (!verified.length) return null;

  const groups = new Map();
  for (const p of verified) {
    const height = p.height ?? 0;
    const weight = String(p.weight ?? p.chain_weight ?? '0');
    const addr = p.addr || p.peer_id || tr('trust.unknown');
    const key = `${height}:${weight}`;
    if (!groups.has(key)) {
      groups.set(key, {
        tip_hash: p.tip_hash || `0x…${String(height).slice(-4)}`,
        weight,
        peers: [],
      });
    }
    groups.get(key).peers.push(addr);
  }

  const at_height = verified.reduce((m, p) => Math.max(m, p.height ?? 0), 0);
  return {
    at_height,
    reported_tips: [...groups.values()],
    chain_type: raw.chain_type,
  };
}

function enrichPeersFromTrust(connectivityPeers, trustPeers) {
  const trustByAddr = new Map((trustPeers || []).map(p => [p.addr, p]));
  const connByAddr = new Map((connectivityPeers || []).map(p => [p.addr, p]));

  const addrs = new Set([...(connectivityPeers || []).map(p => p.addr), ...(trustPeers || []).map(p => p.addr)]);
  return [...addrs].map(addr => {
    const c = connByAddr.get(addr) || {};
    const t = trustByAddr.get(addr) || {};
    const caps = c.capabilities || {};
    return {
      peer_id: t.peer_id || c.peer_id || addr,
      addr,
      score: t.score ?? 50,
      beacon_proofs: t.beacon_proofs ?? caps.beacon_proofs ?? true,
      shard_proofs: t.shard_proofs ?? caps.shard_proofs ?? true,
      connected_since_secs: c.connected_since_secs ?? t.connected_since_secs ?? 0,
      latency_ms: c.latency_ms ?? 0,
      height: c.height ?? 0,
      version: c.version || tr('common.notAvailable'),
      protocol: c.protocol || tr('common.notAvailable'),
    };
  });
}

function PeerTable({ peers, perspective, disagreementPeerIds, onRemovePeer, removeBusy }) {
  if (!peers?.length) return null;
  return (
    <table className="tbl peer-tbl">
      <thead>
        <tr>
          <th>{tr('trust.peer')}</th>
          {perspective === 'trust' ? (
            <>
              <th>{tr('trust.reputation')}</th>
              <th>{tr('trust.capability')}</th>
              <th style={{ textAlign: 'end' }}>{tr('trust.connected')}</th>
            </>
          ) : (
            <>
              <th style={{ textAlign: 'end' }}>{tr('trust.latency')}</th>
              <th style={{ textAlign: 'end' }}>{tr('chain.height')}</th>
              <th>{tr('trust.capability')}</th>
              <th style={{ textAlign: 'end' }}>{tr('trust.connected')}</th>
              {onRemovePeer && <th style={{ width: 40 }} />}
            </>
          )}
        </tr>
      </thead>
      <tbody>
        {peers.map(p => {
          const flagged = disagreementPeerIds?.has(p.addr) || disagreementPeerIds?.has(p.peer_id);
          const repClass = p.score >= 75 ? '' : p.score >= 50 ? 'low' : 'bad';
          return (
            <tr key={p.peer_id || p.addr}>
              <td className="peer-cell">
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="peer-addr">{p.addr}</span>
                  {flagged && <Pill kind="bad">{tr('trust.disagreeing')}</Pill>}
                </div>
                <div className="peer-meta">
                  <span>{p.version}</span>
                  <span className="sep">·</span>
                  <span>{p.protocol}</span>
                  {perspective === 'trust' && (
                    <>
                      <span className="sep">·</span>
                      <span>{tr('trust.atHeight', { height: fmtHeight(p.height) })}</span>
                    </>
                  )}
                </div>
              </td>
              {perspective === 'trust' ? (
                <>
                  <td>
                    <div className="mono" style={{ color: 'var(--fg-1)', fontWeight: 600 }}>{p.score}</div>
                    <div className="rep-bar"><span className={repClass} style={{ width: `${Math.min(100, p.score)}%` }} /></div>
                  </td>
                  <td>
                    <div className="cap-cell">
                      <Pill kind={p.beacon_proofs ? 'ok' : 'warn'}>{tr('common.beacon')}</Pill>
                      <Pill kind={p.shard_proofs ? 'ok' : 'warn'}>{tr('proof.shard')}</Pill>
                    </div>
                  </td>
                  <td className="dim" style={{ textAlign: 'end', fontSize: 11.5 }}>{fmtAgo(p.connected_since_secs)}</td>
                </>
              ) : (
                <>
                  <td className="mono" style={{ textAlign: 'end', fontWeight: 600, color: p.latency_ms < 60 ? 'var(--ok)' : p.latency_ms < 150 ? 'var(--fg-2)' : 'var(--warn)' }}>{p.latency_ms} ms</td>
                  <td className="mono dim" style={{ textAlign: 'end' }}>{fmtHeight(p.height)}</td>
                  <td>
                    <div className="cap-cell">
                      <Pill kind={p.beacon_proofs ? 'ok' : 'warn'}>{tr('common.beacon')}</Pill>
                      <Pill kind={p.shard_proofs ? 'ok' : 'warn'}>{tr('proof.shard')}</Pill>
                    </div>
                  </td>
                  <td className="dim" style={{ textAlign: 'end', fontSize: 11.5 }}>{fmtAgo(p.connected_since_secs)}</td>
                  {onRemovePeer && (
                    <td style={{ textAlign: 'end' }}>
                      <button type="button" className="toolbtn ghost" title={tr('trust.disconnect')} disabled={removeBusy} onClick={() => onRemovePeer(p)}>
                        <Icon name="external" size={12} />
                      </button>
                    </td>
                  )}
                </>
              )}
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function TrustCard({ trust, hasDisagreement = false, disagreementPeerIds, enrichedPeers }) {
  const peers = enrichedPeers || trust.peers || [];
  const tone = hasDisagreement ? 'bad' : trust.trusted ? 'ok' : 'warn';
  const status = hasDisagreement ? tr('trust.conflict') : trust.trusted ? tr('trust.trusted') : tr('trust.insufficient');
  const median = peers.length
    ? Math.round([...peers.map(p => p.score)].sort((a, b) => a - b)[Math.floor(peers.length / 2)])
    : '—';

  return (
    <Card
      title={tr('trust.title')}
      right={
        <>
          <span className="dim" style={{ fontSize: 11 }}>
            {tr('trust.required', { counts: `${trust.connected} / ${trust.required}` })}
          </span>
          <Pill kind={tone}>{status}</Pill>
        </>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div className="row">
          <TrustKPI
            label={tr('peer.floor')}
            value={`${trust.connected} / ${trust.required}`}
            sub={trust.trusted ? tr('trust.aboveFloor') : tr('trust.belowFloor')}
            tone={tone}
            glyph={<Icon name="shield" size={16} />}
          />
          <TrustKPI
            label={tr('trust.independent')}
            value={peers.length}
            sub={tr('trust.verifyingTip')}
            tone="acc"
            glyph={<Icon name="peers" size={16} />}
          />
          <TrustKPI
            label={tr('trust.median')}
            value={median}
            sub={tr('trust.score')}
            tone="neutral"
            glyph={<Icon name="shield" size={16} />}
          />
        </div>
        {peers.length > 0 && (
          <PeerTable peers={peers} perspective="trust" disagreementPeerIds={disagreementPeerIds} />
        )}
      </div>
    </Card>
  );
}

window.InsufficientBanner = InsufficientBanner;
window.DisagreementBanner = DisagreementBanner;
window.disagreementSignature = disagreementSignature;
window.minorityPeers = minorityPeers;
window.useDisagreementDismissed = useDisagreementDismissed;
window.normalizePeerDisagreement = normalizePeerDisagreement;
window.enrichPeersFromTrust = enrichPeersFromTrust;
window.PeerTable = PeerTable;
window.TrustCard = TrustCard;
