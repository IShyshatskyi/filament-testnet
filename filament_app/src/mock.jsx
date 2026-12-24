// src/mock.jsx — deterministic mock data for Filament light client

const rng = (seed) => { seed = (seed * 9301 + 49297) % 233280; return seed / 233280; };

function randHash(seed, bytes = 32) {
  let h = '', s = seed;
  for (let i = 0; i < bytes; i++) {
    s = (s * 1664525 + 1013904223) >>> 0;
    h += (s & 0xff).toString(16).padStart(2, '0');
  }
  return h;
}

// ── Wallet ────────────────────────────────────────────────────────────────────

const MY_ADDRESS = randHash(0xf11a, 32);

function buildUtxos(scenario) {
  if (scenario === 'empty') return [];
  const base = [
    { height: 134_100, output_idx: 0, value: 5.0,    confirmations: 102, coinbase: false },
    { height: 134_150, output_idx: 2, value: 1.25,   confirmations:  52, coinbase: false },
    { height: 134_178, output_idx: 1, value: 0.5,    confirmations:  24, coinbase: false },
    { height: 134_190, output_idx: 0, value: 10.0,   confirmations:  12, coinbase: true  },
    { height: 134_198, output_idx: 3, value: 0.0042, confirmations:   4, coinbase: false },
  ];
  return base.map((u, i) => ({ ...u, id: `${u.height}:${u.output_idx}`, txid: randHash(0x1000 + i, 32) }));
}

function buildTxHistory(scenario) {
  const items = [
    { type: 'receive', value:  5.00, from: randHash(0x2000, 32), to: MY_ADDRESS, height: 134_100, confirmations: 102, fee: 0.0001 },
    { type: 'send',    value: -0.75, from: MY_ADDRESS, to: randHash(0x2001, 32), height: 134_120, confirmations:  82, fee: 0.0001 },
    { type: 'receive', value:  1.25, from: randHash(0x2002, 32), to: MY_ADDRESS, height: 134_150, confirmations:  52, fee: 0.0001 },
    { type: 'receive', value:  0.50, from: randHash(0x2003, 32), to: MY_ADDRESS, height: 134_178, confirmations:  24, fee: 0.0001 },
    { type: 'receive', value: 10.00, from: 'coinbase', to: MY_ADDRESS,           height: 134_190, confirmations:  12, fee: 0       },
    { type: 'receive', value:  0.0042, from: randHash(0x2004, 32), to: MY_ADDRESS, height: 134_198, confirmations: 4, fee: 0.0001 },
  ];
  if (scenario === 'pending') {
    items.push({ type: 'send', value: -2.0, from: MY_ADDRESS, to: randHash(0x2005, 32), height: null, confirmations: 0, fee: 0.0001 });
  }
  // F-IDX-1: mock rows carry positional outpoints (txid empty like the indexer).
  return items.reverse().map((tx, i) => {
    const shard_id = i % 3;
    const output_created_height = tx.type === 'send' && tx.height != null
      ? Math.max(0, tx.height - 10)
      : tx.height;
    return {
      ...tx,
      id: i,
      txid: '',
      shard_id,
      beacon: false,
      output_created_height,
      output_idx: i % 4,
    };
  });
}

// ── Chains ────────────────────────────────────────────────────────────────────

function buildChains(scenario, chainCount) {
  return Array.from({ length: chainCount }, (_, i) => {
    const isBeacon = i === 0;
    const height   = isBeacon ? 134_202 : 134_202 * 16 - (i * 7 % 50);
    const synced   = scenario !== 'syncing' && scenario !== 'bootstrapping';
    const lag      = synced ? 0 : isBeacon ? 5 : 2 + (i * 3 % 8);
    return {
      chain_id:     i,
      label:        chainLabel(isBeacon, i - 1),
      color:        i === 0 ? 'var(--c-beacon)' : `var(--c-s${i - 1})`,
      is_beacon:    isBeacon,
      height,
      tip_hash:     randHash(0x4000 + i + height, 32),
      mmr_root:     randHash(0x5000 + i + height, 32),
      chain_weight: BigInt(height) * BigInt(0x0000_0000_ffff_0000n),
      status:       lag > 0 ? 'syncing' : 'synced',
      lag_blocks:   lag,
      proof_status: synced ? 'verified' : 'pending',
      last_proof_at: height - (i * 2 % 10),
    };
  });
}

// ── Sync / FlyClient ──────────────────────────────────────────────────────────

function buildSyncState(scenario) {
  const phases = { bootstrapping: 'bootstrapping', syncing: 'syncing', synced: 'synced', empty: 'bootstrapping' };
  const phase  = phases[scenario] || 'synced';
  const progress = phase === 'synced' ? 1.0 : phase === 'syncing' ? 0.82 : 0.35;
  const tip = 134_202;
  return {
    phase,
    progress,
    tip_height:      tip,
    synced_height:   Math.floor(tip * progress),
    sample_count:    Math.floor(320 * progress),
    sample_target:   320,
    peaks_count:     18,
    proof_bytes_rx:  Math.floor(173_000 * progress),
    spv_bytes_saved: Math.floor(12_000_000 * progress),
    bandwidth_ratio: 0.014,
    confidence:      phase === 'synced' ? 0.9999 : progress * 0.9999,
    last_proof_ms:   phase === 'synced' ? 14.7 : null,
  };
}

// ── Peers ─────────────────────────────────────────────────────────────────────

function buildPeers(scenario) {
  if (scenario === 'empty' || scenario === 'bootstrapping') return [];
  return [
    { addr: '203.0.113.47:8334', latency_ms: 28,  version: 'Keystone/0.6.0', height: 134_202, connected_since_secs: 3_601, protocol: 'ShishaNet/v7' },
    { addr: '203.0.113.3:8334',   latency_ms: 71,  version: 'Keystone/0.6.0', height: 134_200, connected_since_secs: 900,   protocol: 'ShishaNet/v7' },
    { addr: '203.0.113.141:8334',   latency_ms: 142, version: 'Keystone/0.5.9', height: 134_199, connected_since_secs: 180,   protocol: 'ShishaNet/v6' },
  ];
}

// ── Peer trust ─────────────────────────────────────────────────────────
// Multi-node trust state: how many reputable peers are connected vs. the configured minimum (2).
// `?mock=insufficient-peers` previews the below-floor warning state.

function buildPeerTrust(scenario) {
  const required = 2;
  if (scenario === 'empty' || scenario === 'bootstrapping') {
    return { connected: 0, required, trusted: false, peers: [] };
  }
  if (scenario === 'insufficient-peers') {
    return {
      connected: 1,
      required,
      trusted: false,
      peers: [
        { peer_id: 'peer-203.0.113.47', addr: '203.0.113.47:8334', score: 82, beacon_proofs: true, shard_proofs: true, connected_since_secs: 3_601 },
      ],
    };
  }
  return {
    connected: 3,
    required,
    trusted: true,
    peers: [
      { peer_id: 'peer-203.0.113.47', addr: '203.0.113.47:8334', score: 88, beacon_proofs: true, shard_proofs: true, connected_since_secs: 3_601 },
      { peer_id: 'peer-203.0.113.3',   addr: '203.0.113.3:8334',   score: 74, beacon_proofs: true, shard_proofs: true, connected_since_secs: 900 },
      { peer_id: 'peer-203.0.113.141',   addr: '203.0.113.141:8334',   score: 61, beacon_proofs: true, shard_proofs: false, connected_since_secs: 180 },
    ],
  };
}

// ── Alerts ────────────────────────────────────────────────────────────────────

let _alertId = 1;
function buildAlerts(scenario) {
  const base = [
    { severity:'INFO',     category:'sync',  title:'Chain synced',      body:'Beacon chain synced to height 134 202',                  view_hint:'chains'  },
    { severity:'INFO',     category:'proof', title:'Proof verified',     body:'Chain weight proof verified — confidence 99.99%',         view_hint:'proofs'  },
    { severity:'INFO',     category:'wallet',title:'Transaction received',body:'Received 5.00 Shard Coin in block 134 100 (Shard 1)',           view_hint:'wallet'  },
    // Instant payment providers (mock)
    { severity:'WARN',     category:'ipp',   title:'Held payment near unlock',
      body:'Café Lindgren · 18.4 Shard Coin via Northwind Pay — return window ends in ~500 blocks; unlock height is close. The provider must settle before the recovery path opens at the unlock height.',
      view_hint:'providers' },
    { severity:'WARN',     category:'ipp',   title:'Unlocked balance not recovered',
      body:'Lumen Instant on Shard 2 — unlock height reached; 50 Shard Coin can be recovered with your signature alone. Recover under Providers → Balances.',
      view_hint:'providers' },
    { severity:'WARN',     category:'ipp',   title:'Escrow policy not backed up',
      body:'Northwind Pay · Beacon balance (24 Beacon Coin) — the 68-byte escrow policy is not in your backup. Without it a restored wallet cannot spend or recover these coins.',
      view_hint:'providers' },
    { severity:'CRITICAL', category:'ipp',   title:'Provider not responding',
      body:'Northwind Pay has not answered for 30 min. Held payments cannot complete; your funds stay in escrow and you can recover them alone from the unlock height.',
      view_hint:'providers' },
    { severity:'INFO',     category:'ipp',   title:'Top-up funding not yet confirmed',
      body:'Northwind Pay · Shard 2 — 80 Shard Coin top-up is broadcast but not in a block yet; that slot becomes available once it is.',
      view_hint:'providers' },
  ];
  if (scenario === 'fork') {
    base.unshift({ severity:'CRITICAL', category:'chain', title:'Fork detected', body:'Beacon fork at height 134 195 — depth 3 blocks. Awaiting resolution.', view_hint:'chains' });
  }
  if (scenario === 'syncing' || scenario === 'bootstrapping') {
    base.unshift({ severity:'WARN', category:'sync', title:'Sync in progress', body:'FlyClient bootstrap at 35% — estimated 2 min remaining', view_hint:'sync' });
  }
  return base.map(a => ({ ...a, id: _alertId++, ts_ms: Date.now() - (Math.random() * 3_600_000) }))
             .sort((a, b) => b.ts_ms - a.ts_ms);
}

// ── Logs ──────────────────────────────────────────────────────────────────────

function buildLogs(scenario) {
  const lines = [
    { level:'INFO',  msg:'Filament light client starting up',                         ts: Date.now() - 5000 },
    { level:'INFO',  msg:'Loading genesis config for network: testnet1',               ts: Date.now() - 4800 },
    { level:'INFO',  msg:'Connecting to peer 203.0.113.47:8334',                    ts: Date.now() - 4600 },
    { level:'INFO',  msg:'Peer handshake complete — Keystone/0.6.0 ShishaNet/v7',     ts: Date.now() - 4400 },
    { level:'INFO',  msg:'Requesting chain weight proof from peer',                    ts: Date.now() - 4200 },
    { level:'INFO',  msg:'Chain weight proof received — 173 KB, 320 samples',         ts: Date.now() - 4000 },
    { level:'INFO',  msg:'Proof verification passed — confidence 99.99%',             ts: Date.now() - 3800 },
    { level:'INFO',  msg:'Applying MMR peaks from proof (18 peaks)',                  ts: Date.now() - 3600 },
    { level:'INFO',  msg:'Subscribing to beacon headers via LightBeaconHeader stream', ts: Date.now() - 3400 },
    { level:'INFO',  msg:'Synced to beacon height 134202',                            ts: Date.now() - 1000 },
  ];
  if (scenario === 'fork') lines.push({ level:'WARN', msg:'Fork detected at beacon height 134195 — depth 3', ts: Date.now() - 200 });
  return lines.map((l, i) => ({ ...l, id: i }));
}

// ── Full state ─────────────────────────────────────────────────────────────────

// ── F2F messages ─────────────────────────────────────────────────────────────

const MOCK_F2F_PUBKEY = randHash(0xf2f0, 33);

function buildF2fMessages(scenario) {
  const peer1 = randHash(0xf001, 32);
  const peer2 = randHash(0xf002, 32);
  if (scenario === 'empty') return [];
  return [
    {
      from_address: peer1,
      msg_type:     'invoice_request',
      received_ms:  Date.now() - 3_600_000,
      raw: { invoice_id: randHash(0x1a, 16), amount_atoms: 500_000, shard_id: 0, memo: 'Coffee', expiry_height: 134_300 },
    },
    {
      from_address: peer2,
      msg_type:     'payment_proof',
      received_ms:  Date.now() - 900_000,
      raw: { invoice_id: randHash(0x1b, 16), txid: randHash(0x2b, 32), height_hint: 134_201, idx_hint: 1 },
    },
    {
      from_address: peer1,
      msg_type:     'payment_ack',
      received_ms:  Date.now() - 120_000,
      raw: { invoice_id: randHash(0x1c, 16) },
    },
  ];
}

// Offline demo of GET /network and GET /network/run (L-UI-8). Sample values, demo switch only.
function buildNetworkInfo(network) {
  return { network: network || 'testnet1', genesis_shard_count: 3, epoch_length: 256,
           genesis_hash: randHash(0x6e5e, 32), source: 'preset' };
}

function buildRunCard(info) {
  const hour = 3600_000;
  const start = new Date(Date.now() - 2 * hour).toISOString().replace(/\.\d+Z$/, 'Z');
  const end   = new Date(Date.now() + 4 * hour).toISOString().replace(/\.\d+Z$/, 'Z');
  return {
    configured: true,
    source: null,
    fetched_at: Math.floor(Date.now() / 1000),
    card: {
      network: info.network, title: 'Demo run (sample card)', status: 'running',
      schedule: { startAt: start, endAt: end },
      genesis: { published: true, hash: info.genesis_hash, height: 0 },
      access: { pools: ['203.0.113.10:3436'], keystones: ['http://203.0.113.20:18081', 'http://203.0.113.21:18081'],
                indexers: ['https://203.0.113.30:8380'], filamentNetwork: info.network },
      params: { startingShardCount: info.genesis_shard_count, targetBlockIntervalSecs: 150,
                maxBlockSizeBytes: 61440, epochLength: info.epoch_length, profile: 'demo' },
      fleet: { summary: '2 pool, 2 full, 1 indexer', nodes: [
        { label: 'A', kind: 'pool', role: 'producer' }, { label: 'B', kind: 'pool', role: 'producer' },
        { label: 'K1', kind: 'full', role: 'seed' }, { label: 'K2', kind: 'full', role: 'seed' },
        { label: 'E1', kind: 'indexer' } ] },
      topology: { kind: 'mesh', description: 'Two producers and two Keystones in a mesh; the indexer follows both Keystones.',
                  diagram: 'A <-> B\n|     |\nK1 <-> K2\n   |\n  E1' },
      events: [{ id: 'cut-1', at: end, kind: 'disconnect', durationSecs: 600, targets: ['A'],
                 summary: 'Partition A from the mesh', status: 'scheduled' }],
      paramPlans: [],
      notes: 'Sample card shown in demo mode. Testnet coins have no value.',
      updatedAt: start,
    },
  };
}

function buildState(tweaks) {
  const { scenario, chainCount, network } = tweaks;
  const utxos   = buildUtxos(scenario);
  const balance = utxos.reduce((s, u) => s + u.value, 0);
  const pending = scenario === 'pending' ? 2.0 : 0;
  const txHistory = buildTxHistory(scenario);
  const chains  = buildChains(scenario, chainCount);
  const sync    = buildSyncState(scenario);
  const peers   = buildPeers(scenario);
  const peerTrust = buildPeerTrust(scenario);
  const alerts  = buildAlerts(scenario);
  const logs    = buildLogs(scenario);
  const criticalCount = alerts.filter(a => a.severity === 'CRITICAL').length;
  const networkInfo = buildNetworkInfo(network);

  return {
    // wallet
    address: MY_ADDRESS,
    balance,
    balance_unconfirmed: pending,
    beacon_balance: 3,
    beacon_balance_unconfirmed: 0,
    utxos,
    tx_history: txHistory,
    // chain
    chains,
    sync,
    peers,
    peer_trust: peerTrust,
    // system
    alerts,
    criticalCount,
    logs,
    network: network || 'testnet1',
    network_info: networkInfo,
    run_card: buildRunCard(networkInfo),
    version: '0.6.0-dev',
    uptime_start: Date.now() - 7_200_000,
    _backendUrl: null,
    _backendConnected: false,
  };
}

// Offline demo of the sent-transaction list (no node): one stuck send and one included one. Used by backend.jsx only without a backend.
function makeMockSent() {
  const hex = seed => randHash(seed, 32);
  const now = Date.now();
  const nodes = ['http://203.0.113.20:18180', 'http://203.0.113.21:18180'];
  const items = [
    { txid: hex(0x7100), shard_id: 0, beacon: false, created_at_ms: now - 21 * 60_000, to: hex(0x7101),
      amount_atoms: 100_000_000, fee_atoms: 1000, change_atoms: 399_999_000, stage: 'stuck', replaces: null },
    { txid: hex(0x7102), shard_id: 1, beacon: false, created_at_ms: now - 3 * 3600_000, to: hex(0x7103),
      amount_atoms: 25_000_000, fee_atoms: 1200, change_atoms: 74_998_800, stage: 'included', replaces: null },
  ];
  const ok = body => ({ ok: true, status: 200, body });
  const fail = (code, status = 409) => ({ ok: false, status, body: { code, error: code } });
  const find = txid => items.find(t => t.txid === txid);
  const answer = urls => urls.map(keystone => keystone === nodes[1]
    ? { keystone, ok: false, error: 'connection refused' } : { keystone, ok: true });
  return {
    mock: true,
    list: async () => ok({ sent: items, features: ['rebroadcast', 'replace', 'targeted'], keystones: nodes }),
    detail: async txid => {
      const sent = find(txid);
      if (!sent) return fail('not_found', 404);
      const stuck = sent.stage === 'stuck';
      return ok({
        sent,
        stuck: { is_stuck: stuck, reasons: stuck ? ['pending_too_long', 'at_risk'] : [],
          age_secs: Math.round((Date.now() - sent.created_at_ms) / 1000),
          actions: stuck ? ['rebroadcast', 'replace'] : [], min_replacement_fee_atoms: 1500, suggested_fee_atoms: 3000,
          keystones: [{ url: nodes[0], submitted: true, ok: true }, { url: nodes[1], submitted: false }] },
        hint: stuck ? 'Not in a block after 21 minutes. The node that accepted it may be down or the fee too low.' : '',
      });
    },
    hex: async txid => ok({ txid, tx_hex: `mock-signed-transaction-${txid.slice(0, 8)}` }),
    rebroadcast: async (txid, urls) => ok({ txid, results: answer(urls) }),
    replace: async (txid, { fee_atoms, keystones, dry_run }) => {
      const sent = find(txid);
      if (!sent || sent.stage !== 'stuck') return fail('already_replaced');
      if (fee_atoms < 1500) return fail('fee_too_low', 400);
      const change = sent.change_atoms - (fee_atoms - sent.fee_atoms);
      if (change < 0) return fail('change_too_small', 400);
      if (dry_run) return ok({ old_fee_atoms: sent.fee_atoms, new_fee_atoms: fee_atoms, change_before_atoms: sent.change_atoms,
        change_after_atoms: change, payees_unchanged: true, warnings: ['Only one of the two can ever be included.'] });
      const results = answer(keystones);
      if (!results.some(r => r.ok)) return { ok: false, status: 502, body: { code: 'all_failed', results } };
      const replacement = { ...sent, txid: hex(0x7104), created_at_ms: Date.now(), fee_atoms, change_atoms: change,
        stage: 'pending', replaces: sent.txid };
      sent.stage = 'replaced';
      items.unshift(replacement);
      return ok({ replacement, replaced: sent.txid, results });
    },
  };
}
