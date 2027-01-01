// src/backend.jsx — transport layer for Filament light client
//
// Supports two transports — selected automatically at runtime:
//
//   Tauri mode   window.__TAURI__ is defined (running inside the desktop app)
//                → calls window.__TAURI__.core.invoke(cmd, args)
//                → commands live in src-tauri/src/commands.rs
//
//   HTTP mode    window.__TAURI__ is absent (browser / standalone filament binary)
//                → polls http://127.0.0.1:7380 (FILAMENT_API_URL)
//                → routes match filament_server.rs
//
// Endpoint → Tauri command mapping:
//   GET  /health                  → get_health
//   GET  /wallet/address          → get_wallet_address
//   GET  /wallet/balance          → get_wallet_balance
//   GET  /wallet/utxos            → get_wallet_utxos
//   GET  /wallet/history          → get_wallet_history
//   POST /wallet/send             → send_transaction
//   GET  /chain/all               → get_all_chains
//   GET  /chain/beacon            → get_beacon_chain
//   GET  /chain/shard/:id         → get_shard_chain
//   GET  /sync/status             → get_sync_status
//   GET  /sync/trust              → get_peer_trust (MNT-5)
//   GET  /peers                   → get_peers
//   POST /peers                   → add_peer (HTTP) / add_peer (Tauri host+port)
//   DELETE /peers/{id}            → remove_connected_peer
//   POST /proofs/verify           → verify_tx_inclusion
//   GET  /notifications?since=&n= → get_notifications
//   GET  /logs?n=                 → get_logs
//   GET  /config                  → get_config
//   POST /config                  → post_config
//   GET  /events                  → SSE only (no Tauri equivalent yet — polling fallback)
//   GET  /f2f/pubkey              → f2f_get_pubkey
//   GET  /f2f/messages            → f2f_get_messages
//   POST /f2f/send                → f2f_send

// ── Transport detection ───────────────────────────────────────────────────────

const IS_TAURI      = typeof window !== 'undefined' && !!window.__TAURI__;
const FILAMENT_API_URL = (!IS_TAURI && typeof window !== 'undefined' && window.FILAMENT_API_URL) || null;

// Tauri IPC helper — invoke a command defined in commands.rs.
async function tauriInvoke(cmd, args = {}) {
  try {
    return await window.__TAURI__.core.invoke(cmd, args);
  } catch (e) {
    console.warn('[filament] tauri invoke failed:', cmd, e);
    return null;
  }
}

// HTTP fetch helper — used when running against a standalone filament binary.
async function httpFetch(path, opts = {}) {
  if (!FILAMENT_API_URL) return null;
  const ctrl  = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const r = await fetch(FILAMENT_API_URL + path, { signal: ctrl.signal, ...opts });
    clearTimeout(timer);
    if (!r.ok) return null;
    return await r.json();
  } catch {
    clearTimeout(timer);
    return null;
  }
}

// Unified call — picks Tauri IPC or HTTP automatically.
// `httpPath`  e.g. '/wallet/balance'
// `tauriCmd`  e.g. 'get_wallet_balance'
// `tauriArgs` optional object passed to invoke()
// `httpOpts`  optional fetch() options (method, body, headers)
async function apiFetch(httpPath, tauriCmd, tauriArgs = {}, httpOpts = {}) {
  if (IS_TAURI) return tauriInvoke(tauriCmd, tauriArgs);
  return httpFetch(httpPath, httpOpts);
}

// ── SSE (HTTP mode only) ──────────────────────────────────────────────────────
// In Tauri mode there is no SSE — views poll via invoke() on the normal tick
// interval instead.  The _connected flag is set to true immediately in Tauri
// mode so the UI shows a live indicator rather than "disconnected".

const _sseListeners = {
  chain_update:  new Set(),
  tx:            new Set(),
  sync_progress: new Set(),
  peer_change:   new Set(),
  // FI-5: mempool watch events
  tx_pending:    new Set(),
  tx_mempool:    new Set(),
  tx_confirmed:  new Set(),
  tx_left_block: new Set(),
  tx_expired: new Set(),
  // F2F-2: relay message received
  f2f:           new Set(),
  // G-3 / FUD-5: inclusion / confirmation / reorg
  tx_inclusion:  new Set(),
  tx_revert:     new Set(),
  peer_disagreement: new Set(),
  // MNT divergence stream (browser SSE path; was missing and crashed first paint)
  peer_disagreement_cleared: new Set(),
  divergence_escalation: new Set(),
  divergence_pow_checked: new Set(),
};
let _es = null, _esConnected = IS_TAURI; // Tauri: always "connected"
const _connectedListeners = new Set();

function _notifyConnected(v) { _esConnected = v; _connectedListeners.forEach(fn => fn(v)); }

// Route a parsed SSE data object to all registered listeners for its type.
function _dispatchSSE(d) {
  if (!d || !d.type) return;
  const set = _sseListeners[d.type];
  if (set) set.forEach(fn => fn(d));
}

function _ensureSSE() {
  if (IS_TAURI || _es || !FILAMENT_API_URL) return;
  _es = new EventSource(FILAMENT_API_URL + '/events');
  _es.onopen  = () => _notifyConnected(true);
  _es.onerror = () => { _notifyConnected(false); _es.close(); _es = null; };
  // The filament_server sends Event::default().data(json) — fires as `message`.
  // Dispatch by the `type` field in the JSON payload.
  _es.onmessage = e => {
    try { _dispatchSSE(JSON.parse(e.data)); } catch {}
  };
  // Also listen for explicitly typed SSE events (future-proofing).
  for (const type of Object.keys(_sseListeners)) {
    _es.addEventListener(type, e => {
      try { _dispatchSSE(JSON.parse(e.data)); } catch {}
    });
  }
}
function _useSSEEvent(type, handler) {
  React.useEffect(() => {
    if (IS_TAURI || !FILAMENT_API_URL) return;
    if (!_sseListeners[type]) _sseListeners[type] = new Set();
    _sseListeners[type].add(handler);
    _ensureSSE();
    return () => _sseListeners[type].delete(handler);
  }, [type, handler]);
}

/** Imperative SSE subscribe (for non-hook call sites like TerminalMode). No-op in Tauri. */
function subscribeSSE(type, handler) {
  if (IS_TAURI || !FILAMENT_API_URL) return () => {};
  if (!_sseListeners[type]) _sseListeners[type] = new Set();
  _sseListeners[type].add(handler);
  _ensureSSE();
  return () => { _sseListeners[type].delete(handler); };
}

function _useConnected() {
  const [c, setC] = React.useState(_esConnected);
  React.useEffect(() => { _connectedListeners.add(setC); return () => _connectedListeners.delete(setC); }, []);
  return c;
}

// ── Hooks ─────────────────────────────────────────────────────────────────────

// ── Selected account (FIL-ACCOUNTS-1) ────────────────────────
// The app can hold several accounts (window.filamentAccounts). The selected one is remembered in
// localStorage and every wallet read/send below is made for it; 'main' is the account the process started with.
const ACCOUNT_STORAGE_KEY = 'filament.account';
function selectedAccountId() {
  try { return localStorage.getItem(ACCOUNT_STORAGE_KEY) || 'main'; } catch { return 'main'; }
}
function setSelectedAccountId(id) {
  try { localStorage.setItem(ACCOUNT_STORAGE_KEY, id); } catch { /* private mode: selection lasts until reload */ }
  window.__filamentAccount = id;
  window.dispatchEvent(new CustomEvent('filament-account', { detail: id }));
}
// R-48: the desktop (Tauri) escrow, instant-payment and merchant commands act on the main account only. Those
// views therefore use `main` there on purpose and say so (the top bar hides the account switcher on them), instead
// of refusing or silently mixing accounts. Over HTTP they follow the selected account.
function paymentAccountId() { return IS_TAURI ? 'main' : selectedAccountId(); }
const acctQuery = (id) => (id && id !== 'main') ? `?account=${encodeURIComponent(id)}` : '';
const acctArgs  = (id) => ({ account: (id && id !== 'main') ? id : null });
function usePaymentAccount() {
  const sel = useSelectedAccount();
  return IS_TAURI ? 'main' : sel;
}
function useSelectedAccount() {
  const [id, setId] = React.useState(selectedAccountId());
  React.useEffect(() => {
    const on = e => setId(e.detail || 'main');
    window.addEventListener('filament-account', on);
    return () => window.removeEventListener('filament-account', on);
  }, []);
  return id;
}

function useWalletData(tick, paused) {
  const [data, setData] = React.useState(null);
  const [refreshBump, setRefreshBump] = React.useState(0);
  const account = useSelectedAccount();

  React.useEffect(() => {
    if (paused || (!IS_TAURI && !FILAMENT_API_URL)) return;
    const q = acctQuery(account);
    let cancelled = false;
    // Drop the previous account's address at once, so Receive cannot show it under the new name (R-23). A refresh of the
    // same account keeps what is on screen until the answer comes: blanking it made the whole page jump every 5 seconds.
    setData(prev => (prev && prev.account === account ? prev : null));
    Promise.all([
      apiFetch('/wallet/balance' + q, 'get_wallet_balance', acctArgs(account)),
      apiFetch('/wallet/utxos'   + q, 'get_wallet_utxos',   acctArgs(account)),
      apiFetch('/wallet/history' + q, 'get_wallet_history', acctArgs(account)),
      apiFetch('/wallet/address' + q, 'get_wallet_address', acctArgs(account)),
    ]).then(([bal, utxos, history, addr]) => {
      // A slower answer for the account that was selected before must not replace the one on screen (R-23).
      if (cancelled) return;
      if (!bal) setData(null);   // no answer: show no number rather than an old one
      else setData({ balance: bal.confirmed, balance_unconfirmed: bal.unconfirmed, beacon_balance: bal.beacon_confirmed || 0, beacon_balance_unconfirmed: bal.beacon_unconfirmed || 0, balance_partial: !!bal.too_many_outputs, utxos: utxos || [], tx_history: history || [], address: addr?.address || '', account });
    });
    return () => { cancelled = true; };
  }, [tick, paused, refreshBump, account]);

  const onTx = React.useCallback(tx => {
    setData(prev => prev ? { ...prev, tx_history: [tx, ...prev.tx_history] } : prev);
  }, []);
  _useSSEEvent('tx', onTx);

  // W-8: the stage labels call a transaction "confirmed" at Filament's `confirmation_depth`; read it once.
  React.useEffect(() => {
    if (!IS_TAURI && !FILAMENT_API_URL) return;
    Promise.resolve(fetchConfig()).then(c => {
      if (c && c.confirmation_depth != null) setTxConfirmedDepth(c.confirmation_depth);
    }).catch(() => {});
  }, []);

  // FI-5: on tx_confirmed, bump refreshBump to trigger an immediate re-fetch.
  const onTxConfirmed = React.useCallback(() => setRefreshBump(b => b + 1), []);
  _useSSEEvent('tx_confirmed', onTxConfirmed);
  // W-8: `tx_confirmed` now comes at `confirmation_depth`, not at inclusion, so in-block progress
  // (`tx_pending` with a height, sent once per change) refreshes the history too.
  const onTxInBlock = React.useCallback(d => { if (d && d.height != null) setRefreshBump(b => b + 1); }, []);
  _useSSEEvent('tx_pending', onTxInBlock);
  _useSSEEvent('tx_expired', onTxConfirmed);      // same effect: its coins can be spent again
  _useSSEEvent('tx_left_block', onTxConfirmed);   // same effect: re-read the history

  return data;
}

// FI-5 + W-8: Hook to track mempool / in-block / confirmed tx status for the UI.
// `tx_pending` may carry height+confirmations (in block, not yet confirmation_depth).
// Returns `{ pending: Map<txid, { status, confirmations?, height? }> }` via SSE.
function usePendingTxWatch() {
  const [pending, setPending] = React.useState({});

  const onPending = React.useCallback(d => {
    if (!d.txid) return;
    setPending(prev => ({
      ...prev,
      [d.txid]: { ...(prev[d.txid] || {}), ...d, status: 'pending' },
    }));
  }, []);
  const onMempool = React.useCallback(d => {
    if (!d.txid) return;
    setPending(prev => ({ ...prev, [d.txid]: { ...(prev[d.txid] || {}), ...d, status: 'mempool' } }));
  }, []);
  const onConfirmed = React.useCallback(d => {
    if (!d.txid) return;
    // Keep confirmed entries for a brief display, then clean up.
    setPending(prev => ({ ...prev, [d.txid]: { ...(prev[d.txid] || {}), ...d, status: 'confirmed' } }));
    setTimeout(() => setPending(prev => { const n = { ...prev }; delete n[d.txid]; return n; }), 8000);
  }, []);

  const onLeftBlock = React.useCallback(d => {
    if (!d.txid) return;
    setPending(prev => ({
      ...prev,
      [d.txid]: { ...(prev[d.txid] || {}), ...d, status: 'left_block', height: null, confirmations: 0 },
    }));
  }, []);

  // Expired: the alert says so; the banner has nothing left to wait for.
  const onTxGone = React.useCallback(d => {
    setPending(prev => { const n = { ...prev }; delete n[d.txid]; return n; });
  }, []);

  _useSSEEvent('tx_pending',    onPending);
  _useSSEEvent('tx_mempool',    onMempool);
  _useSSEEvent('tx_confirmed',  onConfirmed);
  _useSSEEvent('tx_left_block', onLeftBlock);
  _useSSEEvent('tx_expired', onTxGone);

  return { pending };
}

function useChainData(tick, paused) {
  const [chains, setChains] = React.useState([]);
  React.useEffect(() => {
    if (paused || (!IS_TAURI && !FILAMENT_API_URL)) return;
    apiFetch('/chain/all', 'get_all_chains').then(d => { if (d) setChains(d); });
  }, [tick, paused]);
  // filament_server sends `{ type, data }` for chain_update / sync_progress: unwrap `data`.
  const onUpdate = React.useCallback(e => {
    const u = e?.data ?? e;
    setChains(prev => prev.map(c => c.chain_id === u.chain_id ? { ...c, ...u } : c));
  }, []);
  _useSSEEvent('chain_update', onUpdate);
  return chains;
}

// L-UI-3 / L-UI-4: the network's genesis shard count (`GET /network`). Fixed for a run, so it is asked
// until it is known. `null` before that, with an older Filament, and in Tauri mode (no such command):
// every caller then falls back to the shards it follows.
function useNetworkInfo(tick) {
  const [info, setInfo] = React.useState(null);
  React.useEffect(() => {
    if (!IS_TAURI && !FILAMENT_API_URL) return;
    if (info && tick % 6 !== 0) return;   // again every 30 s: importing a genesis file can change the network
    apiFetch('/network', 'get_network_info').then(d => {
      if (d && Number.isFinite(d.genesis_shard_count)) setInfo(p => (JSON.stringify(p) === JSON.stringify(d) ? p : d));
    }).catch(() => {});
  }, [tick]);
  return info;
}

// L-UI-8: the run card of the portal Filament was pointed at (`GET /network/run`, `portal_url`).
// `null` until it answers; `{ configured:false }` without a portal; `{ unavailable:true }` in Tauri
// mode (no such command yet). Asked every 30 s: the operator edits the card during a run.
function useRunCard(tick, paused) {
  const [run, setRun] = React.useState(IS_TAURI ? { unavailable: true } : null);
  React.useEffect(() => {
    if (paused || IS_TAURI || !FILAMENT_API_URL) return;
    if (tick % 6 !== 0) return;
    // The server waits up to 60 s for a portal that is waking up; do not give up before it does.
    httpFetch('/network/run', { signal: AbortSignal.timeout(65000) }).then(d => {
      if (d && typeof d.configured === 'boolean') setRun(d);
    }).catch(() => {});
  }, [tick, paused]);
  return run;
}

// /health → uptime + package version (never the mock "0.6.0-dev" / 2 h ago).
function useHealth(tick, paused) {
  const [health, setHealth] = React.useState(null);
  React.useEffect(() => {
    if (paused || (!IS_TAURI && !FILAMENT_API_URL)) return;
    if (tick % 3 !== 0) return;
    apiFetch('/health', 'get_health').then(d => {
      if (d && Number.isFinite(d.uptime_secs)) setHealth(d);
    }).catch(() => {});
  }, [tick, paused]);
  return health;
}

function useSyncData(tick, paused) {
  const [sync, setSync] = React.useState(null);
  React.useEffect(() => {
    if (paused || (!IS_TAURI && !FILAMENT_API_URL)) return;
    apiFetch('/sync/status', 'get_sync_status').then(d => { if (d) setSync(d); });
  }, [tick, paused]);
  const onProgress = React.useCallback(e => { const d = e?.data ?? e; if (d?.tip_height !== undefined) setSync(d); }, []);
  _useSSEEvent('sync_progress', onProgress);
  return sync;
}

function usePeerData(tick, paused) {
  const [peers, setPeers] = React.useState([]);
  React.useEffect(() => {
    if (paused || (!IS_TAURI && !FILAMENT_API_URL) || tick % 3 !== 0) return;
    apiFetch('/peers', 'get_peers').then(d => { if (d) setPeers(d); });
  }, [tick, paused]);
  return peers;
}

// MNT-5: multi-node trust state — how many reputable peers are connected for
// the beacon chain vs. the configured minimum, and each qualifying peer's
// own reputation.
function usePeerTrust(tick, paused) {
  const [trust, setTrust] = React.useState(null);
  React.useEffect(() => {
    if (paused || (!IS_TAURI && !FILAMENT_API_URL) || tick % 3 !== 0) return;
    apiFetch('/sync/trust', 'get_peer_trust').then(d => { if (d) setTrust(d); });
  }, [tick, paused]);
  return trust;
}

function usePeerDisagreement() {
  const [disagreement, setDisagreement] = React.useState(null);
  const [escalation, setEscalation] = React.useState(null);
  const onEvent = React.useCallback(d => {
    const normalized = normalizePeerDisagreement(d);
    if (normalized) setDisagreement(normalized);
  }, []);
  const onClear = React.useCallback(() => {
    setDisagreement(null);
    setEscalation(null);
  }, []);
  const onEscalation = React.useCallback(d => {
    if (!d) return;
    setEscalation({
      chain_label: d.chain_label,
      phase: d.phase,
      reason: d.reason,
      heaviest_peer: d.heaviest_peer,
      heaviest_height: d.heaviest_height,
    });
  }, []);
  const onPowChecked = React.useCallback(d => {
    // The message stays: it goes with 'peer_disagreement_cleared', when the nodes agree or this tip is ours.
    if (d) {
      setEscalation({
        chain_label: d.chain_label,
        phase: 'pow_checked',
        reason: d.reason,
        heaviest_peer: d.heaviest_peer,
        heaviest_height: d.heaviest_height,
      });
    }
  }, []);
  _useSSEEvent('peer_disagreement', onEvent);
  _useSSEEvent('peer_disagreement_cleared', onClear);
  _useSSEEvent('divergence_escalation', onEscalation);
  _useSSEEvent('divergence_pow_checked', onPowChecked);
  React.useEffect(() => {
    if (!IS_TAURI || !window.__TAURI__?.event?.listen) return;
    let unlistens = [];
    window.__TAURI__.event.listen('peer_disagreement', e => {
      const normalized = normalizePeerDisagreement(e.payload);
      if (normalized) setDisagreement(normalized);
    }).then(fn => { unlistens.push(fn); });
    window.__TAURI__.event.listen('peer_disagreement_cleared', () => onClear())
      .then(fn => { unlistens.push(fn); });
    window.__TAURI__.event.listen('divergence_escalation', e => onEscalation(e.payload))
      .then(fn => { unlistens.push(fn); });
    window.__TAURI__.event.listen('divergence_pow_checked', e => onPowChecked(e.payload))
      .then(fn => { unlistens.push(fn); });
    return () => { unlistens.forEach(fn => fn?.()); };
  }, [onClear, onEscalation, onPowChecked]);
  return { disagreement, escalation };
}

function parseHostPort(addr) {
  const idx = addr.lastIndexOf(':');
  if (idx <= 0) return null;
  const host = addr.slice(0, idx);
  const port = parseInt(addr.slice(idx + 1), 10);
  if (!host || !Number.isFinite(port)) return null;
  return { host, port };
}

async function addPeerByAddr(addr) {
  const parsed = parseHostPort(addr);
  if (!parsed) return false;
  if (IS_TAURI) {
    // The command returns nothing, and tauriInvoke answers a failure with null too: ask for `ok`.
    return (await escrowCall('/peers', 'POST', undefined, 'add_peer', { host: parsed.host, port: parsed.port })).ok;
  }
  const r = await httpFetch('/peers', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ addr }),
  });
  return !!r;
}

async function removeConnectedPeer(peer) {
  const peerId = peer?.peer_id || peer?.addr;
  if (!peerId) return false;
  if (IS_TAURI) {
    return (await escrowCall('/peers', 'DELETE', undefined, 'remove_connected_peer', { peerId })).ok;
  }
  const r = await httpFetch(`/peers/${encodeURIComponent(peerId)}`, { method: 'DELETE' });
  return r !== null;
}

async function scanNodeQrUri() {
  let uri = null;
  if (window.filamentMobile?.scanQrCode) {
    uri = await window.filamentMobile.scanQrCode();
  } else if (typeof window.prompt === 'function') {
    uri = window.prompt(tr('peer.pasteUri', { scheme: 'shishanet://' }));
  }
  if (!uri) return null;
  if (IS_TAURI) return tauriInvoke('scan_node_qr', { uri });
  const body = uri.trim().replace(/^shishanet:\/\//, '').split('?')[0];
  const parsed = parseHostPort(body);
  if (!parsed) return null;
  const ok = await addPeerByAddr(`${parsed.host}:${parsed.port}`);
  return ok ? { addr: `${parsed.host}:${parsed.port}` } : null;
}

async function listPeersCached() {
  return apiFetch('/peers', 'list_peers_cached');
}

function useNotifications(tick) {
  const [list, setList] = React.useState({ alerts: [], lastId: 0 });
  React.useEffect(() => {
    if (!IS_TAURI && !FILAMENT_API_URL) return;
    apiFetch(`/notifications?since=${list.lastId}&n=50`, 'get_notifications', { since: list.lastId, n: 50 })
      .then(page => setList(prev => addAlertPage(prev, page)));
  }, [tick]);
  return list.alerts;
}

// `opts.beacon` sends beacon-chain coins (FIL-BEACON-1); `opts.account` is the sending account (default: the selected one).
function sendBody(to, amount_atoms, fee_atoms, shard_id, opts) {
  const beacon = !!opts.beacon;
  const body = { to, amount_atoms, fee_atoms, shard_id, beacon };
  // Paying an invoice: its id alone binds the payment to it and lets a second payment be refused. The merchant's
  // key, when the invoice has one, also schedules a PaymentProof after inclusion (A6.3).
  if (opts.invoice_id) {
    body.invoice_id = opts.invoice_id;
    if (opts.f2f_pubkey_hex) body.f2f_pubkey_hex = opts.f2f_pubkey_hex;
  }
  // From a link with an amount but no invoice: refused when the same amount already went to that address.
  if (opts.from_link) body.from_link = true;
  if (opts.pay_again) body.pay_again = true;   // the user confirmed a second payment
  // SAM-11: optional short-address hint on payment output 0 (`to` must already be the slot address).
  if (opts.short_slot_id != null && opts.short_slot_id !== '') {
    const n = Number(opts.short_slot_id);
    if (Number.isInteger(n)) body.short_slot_id = n;
  }
  if (opts.secret_key_hex) body.secret_key_hex = opts.secret_key_hex;
  return body;
}

async function sendTransaction(to, amount_atoms, fee_atoms, shard_id = 0, opts = {}) {
  const account = opts.account !== undefined ? opts.account : selectedAccountId();
  const q = acctQuery(account);
  const body = sendBody(to, amount_atoms, fee_atoms, shard_id, opts);
  return apiFetch(
    '/wallet/send' + q,
    'send_transaction',
    { args: { ...body, account: (account && account !== 'main') ? account : null } },
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
  );
}

/** Refused as a repeat, which the user may confirm: 'invoice', 'link' or null. The desktop command gives only the text. */
function repeatOf(error) {
  if (/^this invoice already has payments sent from here/.test(error)) return 'invoice';
  return /^the same amount was already sent from here/.test(error) ? 'link' : null;
}

/**
 * L-UI-5: like `sendTransaction`, but a failed call says why instead of resolving to `null`.
 * Resolves to the server's reply on success, else `{ error, status }` (`status` 0 = nothing answered;
 * `error` is the server's own text when it sent one, e.g. "shard 3 not synced yet ..." with status 503).
 * `repeat` is set when the send was refused as a second payment (see `repeatOf`): `opts.pay_again` sends it.
 * In the desktop app `error` is the command's own text. With no backend a failure has no detail.
 */
async function sendTransactionDetailed(to, amount_atoms, fee_atoms, shard_id = 0, opts = {}) {
  // `opts.keystones`: send only through these nodes (offered only when the node lists `targeted`).
  const only = opts.keystones && opts.keystones.length ? { keystones: opts.keystones } : {};
  if (IS_TAURI) {
    const account = opts.account !== undefined ? opts.account : selectedAccountId();
    const args = { ...sendBody(to, amount_atoms, fee_atoms, shard_id, opts), account: (account && account !== 'main') ? account : null };
    return window.__TAURI__.core.invoke('send_transaction', { args }).catch(e => ({ error: String(e), status: 0, repeat: repeatOf(String(e)) }));
  }
  if (!FILAMENT_API_URL) {
    const r = await sendTransaction(to, amount_atoms, fee_atoms, shard_id, opts);
    return r?.txid ? r : { error: '', status: 0 };
  }
  const account = opts.account !== undefined ? opts.account : selectedAccountId();
  const ctrl  = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const r = await fetch(FILAMENT_API_URL + '/wallet/send' + acctQuery(account), {
      signal: ctrl.signal, method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...sendBody(to, amount_atoms, fee_atoms, shard_id, opts), ...only }),
    });
    clearTimeout(timer);
    const j = await r.json().catch(() => null);
    return r.ok ? j : { error: (j && j.error) || '', status: r.status, repeat: repeatOf((j && j.error) || ''), problem: j?.problem };
  } catch {
    clearTimeout(timer);
    return { error: '', status: 0 };
  }
}

/**
 * F-IDX-2: advisory indexer stage for a tx Filament just sent (or any kept record).
 * Returns `{ status, advisory, source, ... }` from `GET /wallet/tx/{txid}/stage`.
 * HTTP mode only (Tauri `send_transaction` already returns `tx_hex`).
 */
async function fetchTxStage(txid) {
  if (!txid || IS_TAURI) return null;
  return httpFetch(`/wallet/tx/${encodeURIComponent(txid)}/stage`);
}

/**
 * B5: verify that an output of a shard block is committed by that block.
 * `req` = `{ shard_id, height, output_idx, recipient?, amount_atoms? }` (positional: there is no txid
 * index). Resolves to the verdict `{ valid, assurance, checks[], keystones_agreeing, reason?, ... }`.
 */
async function verifyTxInclusion(req) {
  return apiFetch(
    '/proofs/verify',
    'verify_tx_inclusion',
    { args: req },
    { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req) },
  );
}

async function fetchLogs(n = 200) {
  return apiFetch(`/logs?n=${n}`, 'get_logs', { n });
}
/** The node's log lines, asked for only while the Logs screen is open. `sample` is shown in demo mode only. */
function useLogs(tick, sample) {
  const live = IS_TAURI || !!FILAMENT_API_URL;
  const [rows, setRows] = React.useState([]);
  React.useEffect(() => {
    if (!live) return;
    let open = true;
    fetchLogs().then(d => { if (open && Array.isArray(d)) setRows(d); }).catch(() => {});
    return () => { open = false; };
  }, [tick]);
  return live ? rows : sample;
}
async function fetchConfig() {
  return apiFetch('/config', 'get_config');
}
async function postConfig(cfg) {
  return apiFetch(
    '/config',
    'post_config',
    { cfg },
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg) },
  );
}

// Tauri command arguments: a parameter `slot_id` is sent as `slotId`. A name Tauri does not know is
// ignored, so a wrong one is an error at best and a silent default at worst. A struct parameter `args`
// is sent as `{ args: { … } }`, its fields spelled as in Rust. tests/tauri_ipc_args.test.mjs checks every call.

// ── Invoice commands (Phase 10 + PD-8/9) ─────────────────────────────────────

/**
 * Create a new invoice, open for `expiry_blocks` beacon blocks from now (0: no end).
 * Returns the base64url invoice id on success.
 */
async function createInvoice({ recipient_hex, amount_atoms, shard_id, memo, expiry_blocks }) {
  return apiFetch(
    '/invoice/create',
    'create_invoice',
    { args: { recipient_hex, amount_atoms, shard_id, memo, expiry_blocks } },
    { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ recipient_hex, amount_atoms, shard_id, memo, expiry_blocks }) },
  );
}

/**
 * List all invoices; returns an array of `shisha:` URI strings.
 */
async function listInvoices() {
  return apiFetch('/invoice/list', 'list_invoices');
}

/**
 * Load a single invoice by base64url id.
 * Returns `{ invoice_id, uri, state, amount_atoms, shard_id, memo }`.
 */
async function getInvoice(b64Id) {
  return apiFetch(`/invoice/${b64Id}`, 'get_invoice', { b64Id });
}

/**
 * PD-8: Return the `shisha:` URI string for QR display.
 */
async function getInvoiceQr(b64Id) {
  if (IS_TAURI) return tauriInvoke('get_invoice_qr', { b64Id });
  const inv = await httpFetch(`/invoice/${b64Id}`);
  return inv?.uri ?? null;
}

/**
 * PD-9: Parse a scanned / pasted `shisha:` URI.
 * Returns `{ recipient_hex, amount_atoms, shard_id, memo, expiry_height, invoice_id }`.
 */
async function importInvoiceFromUri(uri) {
  if (IS_TAURI) return tauriInvoke('import_invoice_from_uri', { uri });
  // HTTP: the server parses it; the route is a GET with the URI as a query parameter.
  return httpFetch(`/invoice/parse?uri=${encodeURIComponent(uri)}`);
}

/**
 * Cancel (archive) an invoice.
 */
async function cancelInvoice(b64Id) {
  return apiFetch(
    `/invoice/${b64Id}/cancel`,
    'cancel_invoice',
    { b64Id },
    { method: 'POST' },
  );
}

/**
 * Stamp outpoint hints on an invoice (Path-2 hybrid match).
 * Prefer F2F PaymentProof for the automatic path; this is for API/manual use.
 */
async function applyInvoiceHints({ b64_id, height_hint, idx_hint, txid_hex }) {
  return apiFetch(
    `/invoice/${b64_id}/hints`,
    'apply_invoice_hints',
    { args: { b64_id, height_hint, idx_hint, txid_hex } },
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ height_hint, idx_hint, txid_hex }),
    },
  );
}

window.filamentInvoice = {
  createInvoice,
  listInvoices,
  getInvoice,
  getInvoiceQr,
  importInvoiceFromUri,
  cancelInvoice,
  applyInvoiceHints,
};

// ── Contact / address-book commands (AB-3..AB-7) ──────────────────────────────

// The calls that change a contact throw with the reason when they fail: the view reports success otherwise.

async function listContacts() {
  return apiFetch('/contacts', 'list_contacts');
}

async function addContact({ name, address_hex, shard_id, notes }) {
  const contact = { name, address_hex, shard_id: shard_id ?? 0, notes: notes ?? '' };
  return acctCall('/contacts', 'POST', contact, 'add_contact', { args: contact });
}

async function getContact(id) {
  return apiFetch(`/contacts/${id}`, 'get_contact', { id });
}

async function updateContact({ id, name, address_hex, shard_id, notes }) {
  return acctCall(`/contacts/${id}`, 'PUT', { name, address_hex, shard_id, notes },
    'update_contact', { args: { id, name, address_hex, shard_id, notes } });
}

async function deleteContact(id) {
  return acctCall(`/contacts/${id}`, 'DELETE', undefined, 'delete_contact', { id });
}

async function resolveContact(name_or_hex) {
  return apiFetch('/contacts', 'resolve_contact', { nameOrHex: name_or_hex });
}

async function importContactFromQr(uri) {
  return acctCall('/contacts/import', 'POST', { uri }, 'import_contact_from_qr', { uri });
}

async function exportContactAsQr(id) {
  if (IS_TAURI) return tauriInvoke('export_contact_as_qr', { id });
  return httpFetch(`/contacts/${id}/qr`);
}

/** The address book, read again after every change to it. */
function useContacts() {
  const [contacts, setContacts] = React.useState([]);
  React.useEffect(() => {
    let live = true;
    const load = () => Promise.resolve(window.filamentContacts?.listContacts()).then(cs => { if (live) setContacts(cs || []); }).catch(() => {});
    load();
    window.addEventListener('filament-contacts', load);
    return () => { live = false; window.removeEventListener('filament-contacts', load); };
  }, []);
  return contacts;
}

window.filamentContacts = {
  listContacts,
  addContact,
  updateContact,
  getContact,
  deleteContact,
  resolveContact,
  importContactFromQr,
  exportContactAsQr,
};

// ── F2F transport (F2F-2/3) ───────────────────────────────────────────────────

/**
 * Returns `{ pubkey: hex }` — this wallet's F2F identity public key.
 * Share with correspondents so they can encrypt messages for you.
 */
async function f2fGetPubkey() {
  if (!IS_TAURI && !FILAMENT_API_URL) return { pubkey: MOCK_F2F_PUBKEY };
  return apiFetch('/f2f/pubkey', 'f2f_get_pubkey');
}

/**
 * Returns `{ messages: [...] }` — decrypted inbound F2F messages.
 */
async function f2fGetMessages() {
  if (!IS_TAURI && !FILAMENT_API_URL) return { messages: buildF2fMessages('synced') };
  return apiFetch('/f2f/messages', 'f2f_get_messages');
}

/**
 * Encrypt and relay an F2F message to a recipient.
 * @param {string} to             - Recipient wallet address (32-byte hex).
 * @param {string} recipientPubkey - Recipient's F2F pubkey (33-byte hex).
 * @param {string} payloadHex     - F2F wire-encoded message (hex).
 */
async function f2fSend({ to, recipientPubkey, payloadHex }) {
  return apiFetch(
    '/f2f/send',
    'f2f_send',
    { to, recipientPubkey, payloadHex },
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to, recipient_pubkey: recipientPubkey, payload_hex: payloadHex }),
    },
  );
}

window.filamentF2f = { f2fGetPubkey, f2fGetMessages, f2fSend };

// ── Mobile commands (Phase 4) ─────────────────────────────────────────────────
// These call Tauri IPC when running in the Tauri mobile app.
// On desktop / browser they no-op or throw a descriptive error.

const IS_MOBILE = IS_TAURI && (
  typeof navigator !== 'undefined' &&
  /android|ipad|iphone|ipod/i.test(navigator.userAgent || navigator.vendor || '')
);

/**
 * Open the device camera and scan a QR code.
 * Returns `{ text, format }` or throws on cancel / permission denied.
 */
async function scanQrCode() {
  if (!IS_TAURI) throw new Error('QR scanning is only available in the Tauri app');
  return tauriInvoke('scan_qr_code');
}

/**
 * Returns `{ available: bool, biometric_type: string }`.
 * Safe to call on all platforms — returns `available: false` on desktop.
 */
async function getBiometricStatus() {
  if (!IS_TAURI) return { available: false, biometric_type: 'none' };
  return tauriInvoke('biometric_status') ?? { available: false, biometric_type: 'none' };
}

/**
 * Prompt Face ID / fingerprint authentication.
 * Returns `true` on success, `false` on user-cancel, throws on error.
 */
async function authenticateBiometric(reason = 'Authenticate to access your Filament wallet') {
  if (!IS_TAURI) throw new Error('Biometric auth is only available in the Tauri mobile app');
  return tauriInvoke('biometric_authenticate', { reason });
}

/**
 * Fire a local OS notification for a transaction event.
 * No-op on desktop (server-side notifications use the NotifRing instead).
 */
async function notifyTxConfirmed({ txid, amount_coins, direction, block_height }) {
  if (!IS_TAURI) return;
  return tauriInvoke('notify_tx_confirmed', { args: { txid, amount_coins, direction, block_height } });
}

/**
 * Import a Schnorr private key (hex) into the Stronghold vault.
 * Returns `{ public_key_hex }` — the private key never leaves the vault.
 */
async function secureStoreKey(private_key_hex, password) {
  if (!IS_TAURI) throw new Error('secureStoreKey is only available in the Tauri mobile app');
  return tauriInvoke('secure_store_key', { args: { private_key_hex, password } });
}

/**
 * Retrieve the Schnorr public key (x-only, BIP-340) from the vault.
 * Returns `{ public_key_hex }`.
 */
async function secureLoadPubkey(password) {
  if (!IS_TAURI) throw new Error('secureLoadPubkey is only available in the Tauri mobile app');
  return tauriInvoke('secure_load_pubkey', { password });
}

/**
 * Returns `true` if a Stronghold vault exists on this device.
 * Always returns `false` on desktop.
 */
async function secureHasKey() {
  if (!IS_TAURI) return false;
  return tauriInvoke('secure_has_key') ?? false;
}

// ── Hardware wallet commands (Phase 5 — FA-8) ─────────────────────────────────
// Desktop Tauri: real USB HID via hidapi → Ledger HCRN app.
// Browser / mobile: stubs that surface a clear error.

/**
 * List all connected Ledger devices.
 * Returns `[{ path, product_id, manufacturer, product }]` or throws.
 */
async function hwListDevices() {
  if (!IS_TAURI) {
    // Browser: try WebHID (Chrome 89+, Edge 89+, Opera)
    if (typeof navigator !== 'undefined' && navigator.hid) {
      const LEDGER_VID = 0x2C97;
      const devs = await navigator.hid.requestDevice({ filters: [{ vendorId: LEDGER_VID }] });
      return devs.map(d => ({ path: String(d.productId), product_id: d.productId, manufacturer: 'Ledger', product: d.productName || 'Hardware Wallet' }));
    }
    throw new Error('Hardware wallet access requires the Tauri desktop app or a WebHID-capable browser (Chrome / Edge)');
  }
  const result = await tauriInvoke('hw_list_devices');
  if (!result) throw new Error('hw_list_devices returned null');
  return result;
}

/**
 * Check that the Ledger app is open on `devicePath`.
 * Returns `{ name, major, minor, patch }` or throws with a descriptive error.
 */
async function hwGetAppVersion(devicePath) {
  if (!IS_TAURI) throw new Error('hwGetAppVersion requires Tauri desktop app');
  const result = await tauriInvoke('hw_get_app_version', { devicePath });
  if (!result) throw new Error('hw_get_app_version returned null');
  return result;
}

/**
 * Derive the HCRN address from the Ledger at `devicePath`.
 * Set `confirm: true` to show + verify the address on the device screen.
 * Returns `{ public_key_hex, address, derivation_path }`.
 */
async function hwGetAddress(devicePath, { confirm = false, bip32Path = null } = {}) {
  if (!IS_TAURI) throw new Error('hwGetAddress requires Tauri desktop app');
  const result = await tauriInvoke('hw_get_address', {
    args: { device_path: devicePath, confirm, bip32_path: bip32Path },
  });
  if (!result) throw new Error('hw_get_address returned null');
  return result;
}

/**
 * Sign one input of an HCRN tx with the Ledger (USB / Tauri).
 *
 * `signArgs` must match `SignArgs` in hardware_commands.rs (sighash v2):
 *   chain_id, tx_version (1, TX-11: the one version), locktime, expiration_height, input_index,
 *   inputs[{ prev_height, prev_output_idx, prevout_value, prevout_recipient_hex }],
 *   outputs[{ value, recipient_hex }], ext_bytes_hex
 *
 * Returns `{ signature_hex, address, derivation_path }`.
 * Call once per input, incrementing `input_index`.
 */
// TX-11: the one transaction version (node `TX_VERSION`, Ledger app `handler_sign_tx.c`). The
// version is part of the txid, so signing any other value signs a different transaction.
const TX_VERSION = 1;

async function hwSignTransaction(devicePath, signArgs, { bip32Path = null } = {}) {
  if (!IS_TAURI) throw new Error('hwSignTransaction requires Tauri desktop app');
  if (!signArgs || typeof signArgs !== 'object') {
    throw new Error('hwSignTransaction requires structured SignArgs (not raw tx hex)');
  }
  const args = {
    device_path: devicePath,
    bip32_path: bip32Path ?? signArgs.bip32_path ?? null,
    chain_id: signArgs.chain_id,
    tx_version: signArgs.tx_version ?? TX_VERSION,
    locktime: signArgs.locktime ?? 0,
    expiration_height: signArgs.expiration_height ?? 0,
    input_index: signArgs.input_index ?? 0,
    inputs: signArgs.inputs,
    outputs: signArgs.outputs,
    ext_bytes_hex: signArgs.ext_bytes_hex ?? '',
  };
  const result = await tauriInvoke('hw_sign_transaction', { args });
  if (!result) throw new Error('hw_sign_transaction returned null');
  return result;
}

/** Sign every input in `signArgs` (USB). Returns an array of HwSignResult in input order. */
async function hwSignAllInputs(devicePath, signArgs, { bip32Path = null } = {}) {
  const n = signArgs?.inputs?.length || 0;
  if (!n) throw new Error('SignArgs.inputs must be non-empty');
  const out = [];
  for (let i = 0; i < n; i++) {
    out.push(await hwSignTransaction(devicePath, { ...signArgs, input_index: i }, { bip32Path }));
  }
  return out;
}

/** Build the INS 0x05 signing payload (LE) — mirrors ledger.rs::build_signing_payload. */
function buildLedgerSigningPayload(signArgs) {
  const txVersion = signArgs.tx_version ?? TX_VERSION;
  if (txVersion !== TX_VERSION) throw new Error(`tx_version must be ${TX_VERSION}, got ${txVersion}`);
  const inputs = signArgs.inputs || [];
  const outputs = signArgs.outputs || [];
  if (!inputs.length) throw new Error('inputs required');
  if (signArgs.input_index >= inputs.length) throw new Error('input_index out of range');

  const extHex = signArgs.ext_bytes_hex || '';
  const ext = extHex ? hexToBytes(extHex) : new Uint8Array(0);
  const buf = new ArrayBuffer(27 + inputs.length * 46 + outputs.length * 40 + ext.length);
  const view = new DataView(buf);
  const u8 = new Uint8Array(buf);
  let o = 0;
  view.setUint16(o, signArgs.chain_id, true); o += 2;
  u8[o++] = txVersion;
  view.setUint32(o, signArgs.locktime ?? 0, true); o += 4;
  view.setUint32(o, signArgs.expiration_height ?? 0, true); o += 4;
  view.setUint32(o, signArgs.input_index ?? 0, true); o += 4;
  view.setUint32(o, inputs.length, true); o += 4;
  view.setUint32(o, outputs.length, true); o += 4;
  view.setUint32(o, ext.length, true); o += 4;
  for (const inp of inputs) {
    view.setUint32(o, inp.prev_height, true); o += 4;
    view.setUint16(o, inp.prev_output_idx, true); o += 2;
    // u64 LE
    const v = BigInt(inp.prevout_value);
    view.setUint32(o, Number(v & 0xffffffffn), true);
    view.setUint32(o + 4, Number((v >> 32n) & 0xffffffffn), true);
    o += 8;
    const rec = hexToBytes(inp.prevout_recipient_hex);
    if (rec.length !== 32) throw new Error('prevout_recipient_hex must be 32 bytes');
    u8.set(rec, o); o += 32;
  }
  for (const outp of outputs) {
    const v = BigInt(outp.value);
    view.setUint32(o, Number(v & 0xffffffffn), true);
    view.setUint32(o + 4, Number((v >> 32n) & 0xffffffffn), true);
    o += 8;
    const rec = hexToBytes(outp.recipient_hex);
    if (rec.length !== 32) throw new Error('recipient_hex must be 32 bytes');
    u8.set(rec, o); o += 32;
  }
  u8.set(ext, o);
  return u8;
}

// ── Ledger BLE transport (PH5-2) ─────────────────────────────────────────────
// Nano X / Stax / Flex expose a custom GATT service over BLE.
// The transport runs entirely in the WebView via the Web Bluetooth API
// (navigator.bluetooth) — available on WKWebView iOS 16+ and Chromium Android.
//
// GATT service: 13d63400-2c97-0004-0000-4c6564676572
// Write char:   13d63400-2c97-0004-0002-4c6564676572  (write-without-response)
// Notify char:  13d63400-2c97-0004-0001-4c6564676572

const LEDGER_BLE_SERVICE   = '13d63400-2c97-0004-0000-4c6564676572';
const LEDGER_BLE_NOTIFY    = '13d63400-2c97-0004-0001-4c6564676572';
const LEDGER_BLE_WRITE     = '13d63400-2c97-0004-0002-4c6564676572';
const LEDGER_VID            = 0x2C97;
const BLE_MTU               = 20; // conservative; negotiated up to 156 in practice

// Ledger HID-over-BLE framing:
// Each BLE packet: [channel:2][cmd:1][seq:2][...data]
// First packet:    [0x05 01][0x05][seq:2][apdu_len:2][apdu_data up to MTU-7]
// Continuation:   [0x05 01][0x05][seq:2][apdu_data up to MTU-5]
const BLE_CHANNEL = new Uint8Array([0x05, 0x01]);
const BLE_CMD     = 0x05;

function bleFrame(apduBytes, mtu = BLE_MTU) {
  const packets = [];
  let offset = 0;
  let seq = 0;
  while (offset < apduBytes.length || seq === 0) {
    const isFirst = seq === 0;
    const headerLen = isFirst ? 7 : 5; // channel(2)+cmd(1)+seq(2)+[apduLen(2) if first]
    const chunkLen = Math.min(mtu - headerLen, apduBytes.length - offset);
    const pkt = new Uint8Array(headerLen + chunkLen);
    pkt[0] = BLE_CHANNEL[0]; pkt[1] = BLE_CHANNEL[1];
    pkt[2] = BLE_CMD;
    pkt[3] = (seq >> 8) & 0xff; pkt[4] = seq & 0xff;
    if (isFirst) {
      pkt[5] = (apduBytes.length >> 8) & 0xff;
      pkt[6] = apduBytes.length & 0xff;
    }
    pkt.set(apduBytes.slice(offset, offset + chunkLen), headerLen);
    packets.push(pkt);
    offset += chunkLen;
    seq++;
    if (offset >= apduBytes.length) break;
  }
  return packets;
}

function bleUnframe(packets) {
  // First packet: channel(2)+cmd(1)+seq(2)+apduLen(2)+data
  if (!packets.length) throw new Error('BLE: no response packets');
  const first = packets[0];
  const apduLen = (first[5] << 8) | first[6];
  const out = new Uint8Array(apduLen);
  let pos = 0;
  for (let i = 0; i < packets.length; i++) {
    const skip = i === 0 ? 7 : 5;
    const chunk = packets[i].slice(skip);
    out.set(chunk.slice(0, Math.min(chunk.length, apduLen - pos)), pos);
    pos += chunk.length;
    if (pos >= apduLen) break;
  }
  return out.slice(0, apduLen);
}

// Active BLE session (one at a time — Ledger devices only support one connection)
let _bleDevice = null;
let _bleWrite  = null;
let _bleNotify = null;

async function hwBleAvailable() {
  return typeof navigator !== 'undefined' &&
         navigator.bluetooth &&
         typeof navigator.bluetooth.requestDevice === 'function';
}

async function hwBleScan() {
  if (!(await hwBleAvailable())) throw new Error('Web Bluetooth not available on this platform/browser');
  const dev = await navigator.bluetooth.requestDevice({
    filters: [{ services: [LEDGER_BLE_SERVICE] }],
    optionalServices: [LEDGER_BLE_SERVICE],
  });
  return { id: dev.id, name: dev.name || 'Ledger', device: dev };
}

async function hwBleConnect(bleDeviceOrId) {
  const dev = (typeof bleDeviceOrId === 'object' && bleDeviceOrId.device)
    ? bleDeviceOrId.device : bleDeviceOrId;
  if (_bleDevice && _bleDevice !== dev) {
    try { _bleDevice.gatt.disconnect(); } catch {}
  }
  const server  = await dev.gatt.connect();
  const svc     = await server.getPrimaryService(LEDGER_BLE_SERVICE);
  _bleWrite     = await svc.getCharacteristic(LEDGER_BLE_WRITE);
  _bleNotify    = await svc.getCharacteristic(LEDGER_BLE_NOTIFY);
  _bleDevice    = dev;
  return { id: dev.id, name: dev.name || 'Ledger', path: 'ble:' + dev.id };
}

async function hwBleDisconnect() {
  if (_bleDevice) { try { _bleDevice.gatt.disconnect(); } catch {} }
  _bleDevice = null; _bleWrite = null; _bleNotify = null;
}

// Exchange a raw APDU over the active BLE connection.
// apduHex: hex string of the APDU command bytes.
// Returns hex string of the APDU response (including SW1 SW2).
async function hwBleExchange(apduHex, mtu = BLE_MTU) {
  if (!_bleWrite || !_bleNotify) throw new Error('No BLE device connected — call hwBleConnect first');
  const apdu = new Uint8Array(apduHex.match(/.{2}/g).map(b => parseInt(b, 16)));
  const packets = bleFrame(apdu, mtu);

  const received = [];
  let resolveNotify, rejectNotify;
  const notifyDone = new Promise((res, rej) => { resolveNotify = res; rejectNotify = rej; });

  const handler = (event) => {
    const data = new Uint8Array(event.target.value.buffer);
    received.push(data);
    // First packet carries total APDU length — gather until we have it all
    if (received.length >= 1) {
      const first = received[0];
      const apduLen = (first[5] << 8) | first[6];
      let total = 0;
      for (const p of received) total += p.length - (p === received[0] ? 7 : 5);
      if (total >= apduLen) resolveNotify();
    }
  };
  _bleNotify.addEventListener('characteristicvaluechanged', handler);
  await _bleNotify.startNotifications();

  for (const pkt of packets) {
    await _bleWrite.writeValueWithoutResponse(pkt);
  }

  const timer = setTimeout(() => rejectNotify(new Error('BLE response timeout (5s)')), 5000);
  try {
    await notifyDone;
  } finally {
    clearTimeout(timer);
    _bleNotify.removeEventListener('characteristicvaluechanged', handler);
    await _bleNotify.stopNotifications().catch(() => {});
  }

  const resp = bleUnframe(received);
  return Array.from(resp).map(b => b.toString(16).padStart(2, '0')).join('');
}

// Build an HCRN APDU command bytes (matches ledger.rs APDU format).
// CLA=0xE0, INS, P1, P2, data bytes.
function bleApdu(ins, p1, p2, data = new Uint8Array()) {
  const buf = new Uint8Array(5 + data.length);
  buf[0] = 0xE0; buf[1] = ins; buf[2] = p1; buf[3] = p2; buf[4] = data.length;
  buf.set(data, 5);
  return buf;
}

function hexToBytes(hex) { return new Uint8Array(hex.match(/.{2}/g).map(b => parseInt(b, 16))); }
function bytesToHex(b)   { return Array.from(b).map(x => x.toString(16).padStart(2,'0')).join(''); }

function encodeBip32Path(pathStr) {
  const SHISHA_COIN_TYPE = 20000;
  const DEFAULT_PATH_STR = `m/44'/${SHISHA_COIN_TYPE}'/0'/0/0`;
  const str = pathStr || DEFAULT_PATH_STR;
  const parts = str.replace(/^m\//, '').split('/');
  const buf = new Uint8Array(1 + parts.length * 4);
  buf[0] = parts.length;
  parts.forEach((p, i) => {
    const hardened = p.endsWith("'");
    const n = parseInt(p) | (hardened ? 0x80000000 : 0);
    const off = 1 + i * 4;
    buf[off]   = (n >>> 24) & 0xff; buf[off+1] = (n >>> 16) & 0xff;
    buf[off+2] = (n >>>  8) & 0xff; buf[off+3] =  n & 0xff;
  });
  return buf;
}

async function hwBleGetAppVersion(bleConn) {
  if (!bleConn) throw new Error('No BLE connection');
  const respHex = await hwBleExchange(bytesToHex(bleApdu(0x01, 0x00, 0x00)));
  const resp = hexToBytes(respHex);
  const sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
  if (sw !== 0x9000) throw new Error(`APDU error SW=${sw.toString(16)}`);
  const name = new TextDecoder().decode(resp.slice(0, resp.length - 5));
  return { name, major: resp[resp.length - 5], minor: resp[resp.length - 4], patch: resp[resp.length - 3] };
}

async function hwBleGetAddress(bleConn, { confirm = false, bip32Path = null } = {}) {
  if (!bleConn) throw new Error('No BLE connection');
  const pathBytes = encodeBip32Path(bip32Path);
  const respHex = await hwBleExchange(bytesToHex(bleApdu(0x02, confirm ? 0x01 : 0x00, 0x00, pathBytes)));
  const resp = hexToBytes(respHex);
  const sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
  if (sw !== 0x9000) throw new Error(`APDU error SW=${sw.toString(16)}`);
  const payload = resp.slice(0, resp.length - 2);
  const pubkeyLen = payload[0];
  const pubkeyHex = bytesToHex(payload.slice(1, 1 + pubkeyLen));
  const addrLen = payload[1 + pubkeyLen];
  const address = new TextDecoder().decode(payload.slice(2 + pubkeyLen, 2 + pubkeyLen + addrLen));
  const SHISHA_COIN_TYPE = 20000;
  return { public_key_hex: pubkeyHex, address, derivation_path: bip32Path || `m/44'/${SHISHA_COIN_TYPE}'/0'/0/0` };
}

/**
 * Sign one input over BLE — INS 0x05 (sighash v2), P1/P2 matching the Ledger app.
 * `signArgs` is the same structured object as USB `hwSignTransaction`.
 */
async function hwBleSignTransaction(bleConn, signArgs, { bip32Path = null } = {}) {
  if (!bleConn) throw new Error('No BLE connection');
  if (!signArgs || typeof signArgs !== 'object' || Array.isArray(signArgs) || typeof signArgs === 'string') {
    throw new Error('hwBleSignTransaction requires structured SignArgs (not raw tx hex)');
  }
  const pathBytes = encodeBip32Path(bip32Path);
  const payload = buildLedgerSigningPayload(signArgs);

  // Match ledger.rs: MAX_CHUNK_SIZE 250; P1_FIRST=0x00, P1_NEXT=0x80; P2_MORE=0x00, P2_LAST=0x80
  const INS = 0x05;
  const CHUNK = 250;
  const chunks = [];
  for (let i = 0; i < payload.length; i += CHUNK) chunks.push(payload.slice(i, i + CHUNK));
  if (!chunks.length) chunks.push(new Uint8Array(0));

  let respHex;
  for (let i = 0; i < chunks.length; i++) {
    const isFirst = i === 0;
    const isLast = i === chunks.length - 1;
    const p1 = isFirst ? 0x00 : 0x80;
    const p2 = isLast ? 0x80 : 0x00;
    let data;
    if (isFirst) {
      data = new Uint8Array(pathBytes.length + chunks[i].length);
      data.set(pathBytes);
      data.set(chunks[i], pathBytes.length);
    } else {
      data = chunks[i];
    }
    respHex = await hwBleExchange(bytesToHex(bleApdu(INS, p1, p2, data)));
  }

  const resp = hexToBytes(respHex);
  const sw = (resp[resp.length - 2] << 8) | resp[resp.length - 1];
  if (sw !== 0x9000) throw new Error(`APDU signing error SW=${sw.toString(16)}`);
  const sigHex = bytesToHex(resp.slice(0, Math.min(64, resp.length - 2)));
  const addrResult = await hwBleGetAddress(bleConn, { confirm: false, bip32Path });
  return { signature_hex: sigHex, address: addrResult.address, derivation_path: addrResult.derivation_path };
}

async function hwBleSignAllInputs(bleConn, signArgs, { bip32Path = null } = {}) {
  const n = signArgs?.inputs?.length || 0;
  if (!n) throw new Error('SignArgs.inputs must be non-empty');
  const out = [];
  for (let i = 0; i < n; i++) {
    out.push(await hwBleSignTransaction(bleConn, { ...signArgs, input_index: i }, { bip32Path }));
  }
  return out;
}

/**
 * FIL-HW-VER-1: build the wire transaction from the signing request and the device's signatures
 * (`sigResults` = the array `hwSignAllInputs` returns) and verify every signature against that
 * exact transaction and the output each input spends. Resolves `{ signed_tx_hex, txid_hex,
 * fee_atoms }`; rejects with the reason when anything does not verify (then do not broadcast).
 */
async function hwAssembleTransaction(signArgs, sigResults) {
  if (!IS_TAURI) throw new Error('hwAssembleTransaction requires the Tauri desktop app');
  const args = {
    chain_id: signArgs.chain_id,
    tx_version: signArgs.tx_version ?? TX_VERSION,
    locktime: signArgs.locktime ?? 0,
    expiration_height: signArgs.expiration_height ?? 0,
    inputs: signArgs.inputs,
    outputs: signArgs.outputs,
    ext_bytes_hex: signArgs.ext_bytes_hex ?? '',
    signatures_hex: (sigResults || []).map(r => r.signature_hex),
  };
  const result = await tauriInvoke('hw_assemble_transaction', { args });
  if (!result) throw new Error('hw_assemble_transaction returned null');
  return result;
}

window.filamentHardware = {
  hwListDevices,
  hwGetAppVersion,
  hwGetAddress,
  hwSignTransaction,
  hwSignAllInputs,
  hwAssembleTransaction,
  buildLedgerSigningPayload,
  // BLE transport (PH5-2) — Nano X / Stax / Flex via Web Bluetooth API
  hwBleAvailable,
  hwBleScan,
  hwBleConnect,
  hwBleDisconnect,
  hwBleExchange,
  hwBleGetAppVersion,
  hwBleGetAddress,
  hwBleSignTransaction,
  hwBleSignAllInputs,
};

// ── Broadcast signed transaction (FI-2 fix) ───────────────────────────────────

/**
 * Broadcast a pre-signed transaction hex blob to the network.
 *
 * In Tauri mode calls `broadcast_signed_transaction`; in HTTP mode posts to
 * `/wallet/broadcast`.  Replaces the hardcoded `fetch('http://127.0.0.1:7380…')`
 * calls in view components.
 */
async function broadcastSignedTx(signed_tx_hex, shard_id = 0) {
  return apiFetch(
    '/wallet/broadcast',
    'broadcast_signed_transaction',
    { signedTxHex: signed_tx_hex, shardId: shard_id },
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ signed_tx_hex, shard_id }),
    },
  );
}

// ── Escrow (IPP D14) ──────────────────────────────────────────────────────────
// HTTP `/escrow/*` ↔ Tauri `*_escrow*` commands (filament_server.rs / commands.rs).
// Unlike apiFetch these keep the error text: every call resolves to
// `{ ok, data }`, `{ ok:false, error }`, or `{ ok:false, offline:true }` (no backend).

async function escrowCall(httpPath, method, body, tauriCmd, tauriArgs = {}) {
  if (IS_TAURI) {
    try { return { ok: true, data: await window.__TAURI__.core.invoke(tauriCmd, tauriArgs) }; }
    catch (e) { return { ok: false, error: String(e?.message || e) }; }
  }
  if (!FILAMENT_API_URL) return { ok: false, offline: true };
  try {
    const opts = { method, headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
                   body: body !== undefined ? JSON.stringify(body) : undefined };
    const r = await fetch(FILAMENT_API_URL + httpPath, opts);
    const data = await r.json().catch(() => null);
    return r.ok
      ? { ok: true, data }
      : { ok: false, error: data?.error || `HTTP ${r.status}`, data: data || undefined };
  } catch (e) {
    return { ok: false, offline: true, error: String(e?.message || e) };
  }
}

// Escrow, IPP and merchant data belong to the selected account (FIL-ACCOUNTS-1): the HTTP server keeps them in
// that account's data folder. The desktop commands act on main only (R-48), so in the desktop app these calls are
// always for main and the views that make them say "main account" and hide the account switcher; the call never
// carries an account id there.
async function acctEscrowCall(httpPath, method, body, tauriCmd, tauriArgs = {}) {
  const account = paymentAccountId();
  if (account && account !== 'main') {
    httpPath += (httpPath.includes('?') ? '&' : '?') + `account=${encodeURIComponent(account)}`;
  }
  return escrowCall(httpPath, method, body, tauriCmd, tauriArgs);
}

window.filamentEscrow = {
  list:           ()          => acctEscrowCall('/escrow', 'GET', undefined, 'list_escrows'),
  open:           (req)       => acctEscrowCall('/escrow/open', 'POST', req, 'open_escrow', { req }),
  addOutpoint:    (id, o)     => acctEscrowCall(`/escrow/${encodeURIComponent(id)}/outpoints`, 'POST', o, 'add_escrow_outpoint', { id, outpoint: o }),
  removeOutpoint: (id, h, i)  => acctEscrowCall(`/escrow/${encodeURIComponent(id)}/outpoints/${h}/${i}`, 'DELETE', undefined,
                                            'remove_escrow_outpoint', { id, height: h, outputIdx: i }),
  exportBackup:   ()          => acctEscrowCall('/escrow/backup', 'GET', undefined, 'export_escrow_backup'),
  importBackup:   (backup)    => acctEscrowCall('/escrow/backup', 'POST', backup, 'import_escrow_backup', { backup }),
  pay:            (id, req)   => acctEscrowCall(`/escrow/${encodeURIComponent(id)}/pay`, 'POST', req, 'sign_escrow_payment', { id, req }),
  recover:        (id, req)   => acctEscrowCall(`/escrow/${encodeURIComponent(id)}/recover`, 'POST', req, 'recover_escrow', { id, req }),
};

// Instant payment provider endpoint (IPP-MSG-1 wiring): HTTP `/ipp/*` ↔ Tauri `ipp_*` commands
// (ipp_api.rs). Open a balance through a provider, tell it the funding is in a block, pay (payer half →
// commitment), and — as the merchant — confirm delivery so the provider completes the payment.
window.filamentIpp = {
  open:            (req)      => acctEscrowCall('/ipp/open', 'POST', req, 'ipp_open', { req }),
  funding:         (id, req)  => acctEscrowCall(`/ipp/escrow/${encodeURIComponent(id)}/funding`, 'POST', req, 'ipp_funding', { id, req }),
  pay:             (id, req)  => acctEscrowCall(`/ipp/escrow/${encodeURIComponent(id)}/pay`, 'POST', req, 'ipp_pay', { id, req }),
  deliveryConfirm: (req)      => acctEscrowCall('/ipp/delivery-confirm', 'POST', req, 'ipp_delivery_confirm', { req }),
  dispute:         (id, req)  => acctEscrowCall(`/ipp/escrow/${encodeURIComponent(id)}/dispute`, 'POST', req, 'ipp_dispute', { id, req }),
  offer:           (id, requestId) => acctEscrowCall(`/ipp/escrow/${encodeURIComponent(id)}/offer/${encodeURIComponent(requestId)}`, 'GET', undefined, 'ipp_offer', { id, requestId }),
  merchantCheck:   (req)      => acctEscrowCall('/ipp/merchant-check', 'POST', req, 'ipp_merchant_check', { req }),
  // Merchant inbox / Accept (v0 local JSON).
  merchantInbox:   ()         => acctEscrowCall('/ipp/merchant/inbox', 'GET', undefined, 'ipp_merchant_inbox'),
  agreementsList:  ()         => acctEscrowCall('/ipp/merchant/agreements', 'GET', undefined, 'ipp_merchant_agreements_list'),
  agreementsPut:   (body)     => acctEscrowCall('/ipp/merchant/agreements', 'PUT', body, 'ipp_merchant_agreements_put', { body }),
  agreementsDelete:(id)       => acctEscrowCall(`/ipp/merchant/agreements/${encodeURIComponent(id)}`, 'DELETE', undefined, 'ipp_merchant_agreements_delete', { id }),
};

// SAM client policy (POL-5): HTTP `/sam/policy*` ↔ Tauri `sam_policy_*`. Status drives the
// Providers stale banner; refresh fetches Π(trusted) from configured issuer URLs.
window.filamentSamPolicy = {
  status:  () => escrowCall('/sam/policy', 'GET', undefined, 'sam_policy_status'),
  refresh: () => escrowCall('/sam/policy/refresh', 'POST', {}, 'sam_policy_refresh'),
  // POL-7 transparency archive (proxied via first configured issuer URL).
  archiveHead: () => escrowCall('/sam/policy/archive/head', 'GET', undefined, 'sam_policy_archive_head'),
  archiveList: (opts = {}) => {
    const after = opts.after != null ? Number(opts.after) : 0;
    const limit = opts.limit != null ? Number(opts.limit) : 32;
    const q = `?after=${Number.isFinite(after) ? after : 0}&limit=${Number.isFinite(limit) ? limit : 32}`;
    return escrowCall(`/sam/policy/archive${q}`, 'GET', undefined, 'sam_policy_archive_list', {
      after: Number.isFinite(after) ? after : 0,
      limit: Number.isFinite(limit) ? limit : 32,
    });
  },
};

// S4 slot discovery + Rent / Reassess / Release / P-2 SetMeta publish (operator).
window.filamentSam = {
  slots: () => escrowCall('/sam/slots', 'GET', undefined, 'sam_slots_list'),
  workingSlot: (slotId) => escrowCall(`/sam/working-slots/${Number(slotId)}`, 'GET', undefined, 'sam_working_slot', { slotId: Number(slotId) }),
  setMeta: (req, opts = {}) => {
    const dry = opts.dry_run ? '?dry_run=1' : '';
    return escrowCall(`/sam/set-meta${dry}`, 'POST', req, 'sam_set_meta', {
      req,
      dryRun: !!opts.dry_run,
    });
  },
  rent: (req, opts = {}) => {
    const dry = opts.dry_run ? '?dry_run=1' : '';
    return escrowCall(`/sam/rent${dry}`, 'POST', req, 'sam_rent', {
      req,
      dryRun: !!opts.dry_run,
    });
  },
  reassess: (req, opts = {}) => {
    const dry = opts.dry_run ? '?dry_run=1' : '';
    return escrowCall(`/sam/reassess${dry}`, 'POST', req, 'sam_reassess', { req, dryRun: !!opts.dry_run });
  },
  release: (req, opts = {}) => {
    const dry = opts.dry_run ? '?dry_run=1' : '';
    return escrowCall(`/sam/release${dry}`, 'POST', req, 'sam_release', { req, dryRun: !!opts.dry_run });
  },
};

// ── Accounts (FIL-ACCOUNTS-1) ────────────────────────────────
// HTTP `/accounts*` ↔ Tauri `accounts_*` commands. Every call resolves with the data or REJECTS with an
// Error whose message is the server's (wrong password, label already used, …). Without a backend a small
// in-memory stand-in is used, so the screens can be tried in a browser; it holds no real keys.
async function acctCall(httpPath, method, body, tauriCmd, tauriArgs = {}) {
  const r = await escrowCall(httpPath, method, body, tauriCmd, tauriArgs);
  if (r.ok) return r.data;
  throw new Error(r.offline ? 'Filament is not reachable' : (r.error || 'request failed'));
}

function makeMockAccounts() {
  let n = 0;
  const hex = () => Array.from({ length: 64 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
  const items = [{ id: 'main', label: 'Main', address: hex(), watch_only: false, unlocked: true, _pw: null, _bal: { confirmed: 12.5, unconfirmed: 0, beacon_confirmed: 3, beacon_unconfirmed: 0 } }];
  const pub = a => ({ id: a.id, label: a.label, address: a.address, watch_only: a.watch_only, unlocked: a.unlocked });
  const find = id => { const a = items.find(x => x.id === id); if (!a) throw new Error(`no account '${id}'`); return a; };
  const check = (label, pw) => {
    if (!label.trim() || label.trim().length > 40) throw new Error('a label is 1 to 40 characters');
    if (items.some(a => a.label.toLowerCase() === label.trim().toLowerCase())) throw new Error(`the label '${label.trim()}' is already used`);
    if (pw != null && pw.length < 8) throw new Error('password must be at least 8 characters');
  };
  const add = (label, pw, watch, addr) => {
    check(label, watch ? null : pw);
    const a = { id: 'acct-' + (++n).toString(16).padStart(8, '0'), label: label.trim(), address: addr || hex(), watch_only: watch, unlocked: !watch, _pw: pw, _bal: { confirmed: 0, unconfirmed: 0, beacon_confirmed: 0, beacon_unconfirmed: 0 } };
    items.push(a); return pub(a);
  };
  const wait = v => new Promise(r => setTimeout(() => r(v), 150));
  return {
    list:       () => wait(items.map(pub)),
    create:     ({ label, password }) => wait().then(() => add(label, password, false)),
    importKey:  ({ label, privateKeyHex, password }) => wait().then(() => {
      if (!/^[0-9a-fA-F]{64}$/.test(privateKeyHex)) throw new Error('private key must be 64 hex characters');
      return add(label, password, false);
    }),
    watch:      ({ label, address }) => wait().then(() => {
      if (!/^[0-9a-fA-F]{64}$/.test(address)) throw new Error('an address is 64 hex characters (an x-only public key)');
      return add(label, null, true, address.toLowerCase());
    }),
    unlock:     (id, pw) => wait().then(() => { const a = find(id); if (a.watch_only) throw new Error('this account is watch-only: it has no key here'); if (pw !== a._pw) throw new Error('wrong password'); a.unlocked = true; }),
    lock:       id => wait().then(() => { find(id).unlocked = false; }),
    rename:     (id, label) => wait().then(() => { check(label); find(id).label = label.trim(); }),
    backup:     (id, pw) => wait().then(() => { const a = find(id); if (pw !== a._pw) throw new Error('wrong password'); return JSON.stringify({ note: 'mock backup, not a real key', pubkey_hex: a.address }, null, 2); }),
    remove:     id => wait().then(() => { if (id === 'main') throw new Error('the main account cannot be removed'); items.splice(items.findIndex(a => a.id === id), 1); }),
    balanceOf:  id => wait(find(id)._bal),
  };
}

const _mockAccounts = (IS_TAURI || FILAMENT_API_URL) ? null : makeMockAccounts();

window.filamentAccounts = _mockAccounts ? {
  available: false, mock: true, selected: selectedAccountId, select: setSelectedAccountId, ..._mockAccounts,
} : {
  available: true,
  selected: selectedAccountId,
  select:   setSelectedAccountId,
  list:     () => acctCall('/accounts', 'GET', undefined, 'accounts_list').then(d => Array.isArray(d) ? d : (d?.accounts || [])),
  create:   ({ label, password }) => acctCall('/accounts', 'POST', { label, password }, 'accounts_create', { label, password }),
  importKey: ({ label, privateKeyHex, password }) => acctCall('/accounts/import', 'POST',
    { label, private_key_hex: privateKeyHex, password }, 'accounts_import',
    { label, privateKeyHex, password }),
  watch:    ({ label, address }) => acctCall('/accounts/watch', 'POST', { label, address }, 'accounts_watch', { label, address }),
  unlock:   (id, password) => acctCall(`/accounts/${encodeURIComponent(id)}/unlock`, 'POST', { password }, 'accounts_unlock', { id, password }),
  lock:     (id) => acctCall(`/accounts/${encodeURIComponent(id)}/lock`, 'POST', {}, 'accounts_lock', { id }),
  rename:   (id, label) => acctCall(`/accounts/${encodeURIComponent(id)}/rename`, 'POST', { label }, 'accounts_rename', { id, label }),
  backup:   (id, password) => acctCall(`/accounts/${encodeURIComponent(id)}/backup`, 'POST', { password }, 'accounts_backup', { id, password })
              .then(d => (d && typeof d === 'object') ? d.backup : d),
  remove:   (id) => acctCall(`/accounts/${encodeURIComponent(id)}?confirm=yes`, 'DELETE', undefined, 'accounts_remove', { id }),
  balanceOf: (id) => apiFetch('/wallet/balance' + acctQuery(id), 'get_wallet_balance', acctArgs(id)),
};

// Any change to the account list tells the screens that show it (switcher, Accounts view) to re-read it at once.
for (const m of ['create', 'importKey', 'watch', 'unlock', 'lock', 'rename', 'remove']) {
  const f = window.filamentAccounts[m];
  window.filamentAccounts[m] = async (...a) => {
    const r = await f(...a);
    window.dispatchEvent(new CustomEvent('filament-accounts-changed'));
    return r;
  };
}

// Desktop hot key (IPP D10) — Tauri only; the standalone binary takes --signing-key-file.
window.filamentHotKey = {
  available: IS_TAURI,
  status: ()                        => escrowCall('', 'GET', undefined, 'hot_key_status'),
  create: (password, privateKeyHex) => escrowCall('', 'POST', undefined, 'hot_key_create',
                                                  { password, privateKeyHex: privateKeyHex || null }),
  unlock: (password)                => escrowCall('', 'POST', undefined, 'hot_key_unlock', { password }),
  lock:   ()                        => escrowCall('', 'POST', undefined, 'hot_key_lock'),
  // IPP-HOTKEY-2: the encrypted key file as text (needs the password), restore on a device with
  // no key, and re-encrypt under a new password.
  exportBackup:   (password)          => escrowCall('', 'POST', undefined, 'hot_key_export_backup', { password }),
  restoreBackup:  (backup, password)  => escrowCall('', 'POST', undefined, 'hot_key_restore_backup', { backup, password }),
  changePassword: (oldPassword, newPassword) =>
    escrowCall('', 'POST', undefined, 'hot_key_change_password', { oldPassword, newPassword }),
};

window.filamentBroadcast = { broadcastSignedTx };

window.filamentPeers = {
  addPeer: addPeerByAddr,
  removePeer: removeConnectedPeer,
  listPeersCached,
  scanNodeQr: scanNodeQrUri,
};

// FI-5: expose pending tx watch hook for use in view components.
window.filamentTxWatch = { usePendingTxWatch };

// ── Sent transactions and the stuck-transaction flow ─────────────────────────
// Resolves to `{ ok, status, body }` so a screen can branch on the error `code`; status 0 = nothing answered.
async function sentRequest(path, body, account = selectedAccountId()) {
  const ctrl  = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  try {
    const q = acctQuery(account);
    const url = FILAMENT_API_URL + path + (q ? (path.includes('?') ? '&' + q.slice(1) : q) : '');
    const opts = body === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
    const r = await fetch(url, { signal: ctrl.signal, ...opts });
    const j = await r.json().catch(() => null);
    return { ok: r.ok && !!j, status: r.status, body: j || {} };
  } catch {
    return { ok: false, status: 0, body: {} };
  } finally {
    clearTimeout(timer);
  }
}
const _sentPath = (txid, tail = '') => `/wallet/sent/${encodeURIComponent(txid)}${tail}`;
window.filamentSent = IS_TAURI ? {
  // No desktop commands for these yet: report "not offered".
  list: async () => ({ ok: false, status: 404, body: {} }),
} : FILAMENT_API_URL ? {
  list:        account      => sentRequest('/wallet/sent?status=1', undefined, account),
  utxosOf:     account      => sentRequest('/wallet/utxos', undefined, account),
  detail:      txid         => sentRequest(_sentPath(txid)),
  hex:         txid         => sentRequest(_sentPath(txid, '/hex')),
  rebroadcast: (txid, urls) => sentRequest(_sentPath(txid, '/rebroadcast'), { keystones: urls }),
  replace:     (txid, req)  => sentRequest(_sentPath(txid, '/replace'), req),
} : makeMockSent();
// Shards this Filament follows. The desktop app and the demo have no such route yet: "not offered".
window.filamentShards = !IS_TAURI && FILAMENT_API_URL ? {
  list:   ()      => sentRequest('/sync/shards'),
  follow: shardId => sentRequest('/sync/shards', { shard_id: shardId }),
  unfollow: shardId => sentRequest('/sync/shards', { shard_id: shardId, remove: true }),
} : { list: async () => ({ ok: false, status: 404, body: {} }) };
window.filamentEvents = { on: subscribeSSE };

// Export mobile helpers to window for use in view components.
window.filamentMobile = {
  IS_MOBILE,
  scanQrCode,
  getBiometricStatus,
  authenticateBiometric,
  notifyTxConfirmed,
  secureStoreKey,
  secureLoadPubkey,
  secureHasKey,
};

// ── useBackend: main hook that merges mock + live data ────────────────────────

function useBackend(mockState, tweaks) {
  const connected  = _useConnected();
  const [tick, setTick] = React.useState(0);
  const [paused, setPaused] = React.useState(false);

  React.useEffect(() => {
    const id = setInterval(() => { if (!paused) setTick(t => t + 1); }, 5000);
    return () => clearInterval(id);
  }, [paused]);

  const liveWallet = useWalletData(tick, paused);
  const liveChains = useChainData(tick, paused);
  const liveSync   = useSyncData(tick, paused);
  const livePeers  = usePeerData(tick, paused);
  const livePeerTrust = usePeerTrust(tick, paused);
  const livePeerDisagreement = usePeerDisagreement();
  const liveAlerts = useNotifications(tick);
  const networkInfo = useNetworkInfo(tick);
  const liveHealth = useHealth(tick, paused);
  const runCard    = useRunCard(tick, paused);

  const backendActive = IS_TAURI || !!FILAMENT_API_URL;
  const state = React.useMemo(() => mergeLiveBackendState(mockState, {
    wallet: liveWallet,
    chains: liveChains,
    sync: liveSync,
    peers: livePeers,
    peerTrust: livePeerTrust,
    peerDisagreement: livePeerDisagreement.disagreement,
    divergenceEscalation: livePeerDisagreement.escalation,
    alerts: liveAlerts,
    networkInfo,
    runCard,
    health: liveHealth,
  }, {
    backendActive,
    connected,
    backendUrl: IS_TAURI ? 'tauri://local' : FILAMENT_API_URL,
    isTauri: IS_TAURI,
  }), [mockState, liveWallet, liveChains, liveSync, livePeers, livePeerTrust, livePeerDisagreement, liveAlerts, networkInfo, runCard, liveHealth, connected, backendActive]);

  return { state, paused, setPaused, tick };
}
