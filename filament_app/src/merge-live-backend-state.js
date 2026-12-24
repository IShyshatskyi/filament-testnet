// merge-live-backend-state.js — pure merge for useBackend (also unit-tested).
// Rule: with a live backend, empty/null from the node wins. Never invent sample
// chains, peers, sync, trust, wallet, version, or uptime from the mock.
// Offline demo keeps mockState as-is.

/** Honest wallet placeholders until `/wallet/balance` (etc.) succeeds. */
const EMPTY_LIVE_WALLET = {
  address: '',
  balance: null,
  balance_unconfirmed: null,
  beacon_balance: null,
  beacon_balance_unconfirmed: null,
  balance_partial: false,
  utxos: [],
  tx_history: [],
};

function mergeLiveBackendState(mockState, live, opts) {
  const backendActive = !!opts.backendActive;
  if (!backendActive) {
    return { ...mockState, _backendUrl: null, _backendConnected: false };
  }

  const alerts = live.alerts || [];
  const health = live.health || null;
  const networkInfo = live.networkInfo ?? null;
  const uptimeSecs = health && Number.isFinite(health.uptime_secs) ? health.uptime_secs : null;
  const uptimeStart = uptimeSecs != null ? Date.now() - uptimeSecs * 1000 : null;

  return {
    ...mockState,
    // Wallet: real payload, or empty — never the mock 16.75 / sample history.
    ...(live.wallet || EMPTY_LIVE_WALLET),
    // Lists: empty is a real answer (boot, no peers, thin sync not ready yet).
    chains: live.chains || [],
    peers:  live.peers  || [],
    // Objects: null until the first successful poll — not the mock sample.
    sync:                  live.sync ?? null,
    peer_trust:            live.peerTrust ?? null,
    peer_disagreement:     live.peerDisagreement ?? null,
    divergence_escalation: live.divergenceEscalation ?? null,
    // L-UI-7: empty alerts means no alerts (never "Northwind Pay" CRITICAL).
    alerts,
    network_info:  networkInfo,
    // L-UI-8: the portal's run card as Filament fetched it (null until it answers).
    run_card:      live.runCard ?? null,
    // System: only what /health and /network reported (never "0.6.0-dev" / 2 h ago / testnet1).
    version:       (health && health.version) || null,
    uptime_start:  uptimeStart,
    network:       (networkInfo && networkInfo.network) || null,
    // The Logs screen asks for its lines itself (useLogs); the sample stream is offline-only.
    logs: [],
    criticalCount: alerts.filter(a => a.severity === 'CRITICAL').length,
    _backendUrl:       opts.backendUrl,
    _backendConnected: !!opts.connected,
    _isTauri:          !!opts.isTauri,
  };
}

/**
 * Add one answer of `GET /notifications` (`{ items, last_id }`, newest first) to the alerts shown.
 * Ids start again at 1 when the node restarts: then the next poll asks from the beginning, and what
 * was already shown stays (its ids are made negative so that they cannot clash with new ones).
 */
function addAlertPage(prev, page) {
  if (!page || !Array.isArray(page.items)) return prev;
  if (page.last_id < prev.lastId) {
    return { lastId: 0, alerts: prev.alerts.map(a => (a.id > 0 ? { ...a, id: -(a.ts_ms * 1000 + (a.id % 1000)) } : a)) };
  }
  const fresh = page.items.filter(a => a.id > prev.lastId);
  if (!fresh.length) return prev;
  return { lastId: Math.max(prev.lastId, ...fresh.map(a => a.id)), alerts: [...fresh, ...prev.alerts].slice(0, 200) };
}
