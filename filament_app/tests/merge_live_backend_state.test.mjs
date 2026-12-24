// Empty live lists / missing wallet must not revive mock samples (mock-data audit).
// Run: node --test filament_app/tests/merge_live_backend_state.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const src = fs.readFileSync(path.join(ROOT, 'src/merge-live-backend-state.js'), 'utf8');
const sandbox = {};
vm.runInNewContext(src, sandbox);
const { mergeLiveBackendState, addAlertPage } = sandbox;

const mockState = {
  version: '0.6.0-dev',
  uptime_start: Date.now() - 7_200_000,
  network: 'testnet1',
  balance: 16.75,
  balance_unconfirmed: 2,
  beacon_balance: 3,
  beacon_balance_unconfirmed: 0,
  address: 'aabb'.repeat(16),
  utxos: [{ value: 16.75 }],
  tx_history: [{ id: 'mock-tx', type: 'receive', value: 5 }],
  logs: [{ level: 'INFO', msg: 'mock log' }],
  chains: [{ chain_id: 0, label: 'Beacon', height: 134_202, is_beacon: true, status: 'synced' }],
  peers: [{ addr: '185.220.101.47:8334', height: 134_202 }],
  sync: { phase: 'synced', confidence: 0.9999, tip_height: 134_202, synced_height: 134_202, peaks_count: 8 },
  peer_trust: { connected: 3, required: 2, trusted: true, peers: [{ addr: '185.220.101.47:8334' }] },
  peer_disagreement: { reported_tips: [{ peers: ['a'], height: 1 }] },
  alerts: [{ severity: 'CRITICAL', body: 'Northwind Pay sample' }],
};

const emptyLive = {
  wallet: null,
  chains: [],
  sync: null,
  peers: [],
  peerTrust: null,
  peerDisagreement: null,
  divergenceEscalation: null,
  alerts: [],
  networkInfo: null,
  health: null,
};

test('offline demo keeps mock wallet / version / uptime', () => {
  const state = mergeLiveBackendState(mockState, emptyLive, { backendActive: false });
  assert.equal(state.balance, 16.75);
  assert.equal(state.version, '0.6.0-dev');
  assert.equal(state.network, 'testnet1');
  assert.ok(state.uptime_start);
  assert.equal(state.tx_history.length, 1);
  assert.equal(state._backendConnected, false);
});

test('live backend: empty lists stay empty (no mock sample)', () => {
  const state = mergeLiveBackendState(mockState, emptyLive, {
    backendActive: true,
    connected: true,
    backendUrl: 'http://127.0.0.1:7380',
    isTauri: false,
  });
  assert.deepEqual(state.chains, []);
  assert.deepEqual(state.peers, []);
  assert.equal(state.sync, null);
  assert.equal(state.peer_trust, null);
  assert.equal(state.peer_disagreement, null);
  assert.deepEqual(state.alerts, []);
  assert.equal(state.criticalCount, 0);
  assert.equal(state._backendConnected, true);
});

test('live backend: missing wallet clears mock balance/history (not 16.75)', () => {
  const state = mergeLiveBackendState(mockState, emptyLive, {
    backendActive: true,
    connected: true,
    backendUrl: 'http://127.0.0.1:7380',
    isTauri: false,
  });
  assert.equal(state.balance, null);
  assert.equal(state.beacon_balance, null);
  assert.equal(state.address, '');
  assert.equal(state.utxos.length, 0);
  assert.equal(state.tx_history.length, 0);
  assert.equal(state.version, null);
  assert.equal(state.uptime_start, null);
  assert.equal(state.network, null);
  assert.equal(state.logs.length, 0);
});

test('live backend: health + network_info fill version / uptime / network', () => {
  const before = Date.now();
  const state = mergeLiveBackendState(mockState, {
    ...emptyLive,
    health: { status: 'healthy', uptime_secs: 120, version: '0.1.0' },
    networkInfo: { network: 'testnet2', genesis_shard_count: 15 },
  }, { backendActive: true, connected: true, backendUrl: 'http://x', isTauri: false });

  assert.equal(state.version, '0.1.0');
  assert.equal(state.network, 'testnet2');
  assert.ok(state.uptime_start >= before - 120_000 - 50);
  assert.ok(state.uptime_start <= Date.now() - 120_000 + 50);
});

test('live backend: real wallet replaces the mock', () => {
  const state = mergeLiveBackendState(mockState, {
    ...emptyLive,
    wallet: {
      address: 'ccdd'.repeat(16),
      balance: 0,
      balance_unconfirmed: 0,
      beacon_balance: 1.5,
      beacon_balance_unconfirmed: 0,
      balance_partial: false,
      utxos: [],
      tx_history: [],
    },
    chains: [{ chain_id: 0, label: 'Beacon', height: 42, is_beacon: true, status: 'synced' }],
    peers: [{ addr: '10.0.0.1:8334' }],
    sync: { phase: 'syncing', confidence: 0.5, tip_height: 50, synced_height: 40, peaks_count: 2 },
    peerTrust: { connected: 1, required: 2, trusted: false, peers: [] },
    alerts: [{ severity: 'INFO', body: 'real' }],
    networkInfo: { genesis_shard_count: 15, network: 'devnet' },
    health: { uptime_secs: 10, version: '0.1.0' },
  }, { backendActive: true, connected: true, backendUrl: 'http://x', isTauri: false });

  assert.equal(state.balance, 0);
  assert.equal(state.beacon_balance, 1.5);
  assert.equal(state.address, 'ccdd'.repeat(16));
  assert.equal(state.chains[0].height, 42);
  assert.equal(state.peers[0].addr, '10.0.0.1:8334');
  assert.equal(state.sync.phase, 'syncing');
  assert.equal(state.peer_trust.trusted, false);
  assert.equal(state.network_info.genesis_shard_count, 15);
  assert.equal(state.network, 'devnet');
  assert.equal(state.version, '0.1.0');
  assert.equal(state.alerts[0].body, 'real');
  assert.equal(state.criticalCount, 0);
});

test('useBackend calls mergeLiveBackendState (no inline empty→mock ternary)', () => {
  const backend = fs.readFileSync(path.join(ROOT, 'src/backend.jsx'), 'utf8');
  assert.match(backend, /mergeLiveBackendState\(/);
  assert.match(backend, /useHealth\(/);
  assert.doesNotMatch(backend, /liveChains\.length\s*\?\s*liveChains\s*:\s*mockState\.chains/);
  assert.doesNotMatch(backend, /livePeers\.length\s*\?\s*livePeers\s*:\s*mockState\.peers/);
  assert.doesNotMatch(backend, /livePeerTrust\s*\|\|\s*mockState\.peer_trust/);
  assert.doesNotMatch(backend, /liveSync\s*\|\|\s*mockState\.sync/);
});

test('live backend: the run card is the node\'s answer, never the demo card', () => {
  const withCard = { ...mockState, run_card: { configured: true, card: { title: 'Demo run (sample card)' } } };
  const none = mergeLiveBackendState(withCard, emptyLive, { backendActive: true, connected: true });
  assert.equal(none.run_card, null);
  const off = mergeLiveBackendState(withCard, { ...emptyLive, runCard: { configured: false } }, { backendActive: true, connected: true });
  assert.deepEqual({ ...off.run_card }, { configured: false });
  const demo = mergeLiveBackendState(withCard, emptyLive, { backendActive: false });
  assert.equal(demo.run_card.card.title, 'Demo run (sample card)');
});

test('alerts: the node answers { items, last_id }, and new ones go on top once', () => {
  const a = (id, title) => ({ id, ts_ms: 1000 + id, title });
  let list = { alerts: [], lastId: 0 };
  list = addAlertPage(list, { items: [a(2, 'two'), a(1, 'one')], last_id: 2 });
  assert.deepEqual([...list.alerts.map(x => x.title)], ['two', 'one']);
  list = addAlertPage(list, { items: [a(3, 'three'), a(2, 'two')], last_id: 3 }); // a slow earlier answer overlaps
  assert.deepEqual([...list.alerts.map(x => x.title)], ['three', 'two', 'one']);
  assert.equal(list.lastId, 3);
  assert.equal(addAlertPage(list, null), list, 'no answer changes nothing');
});

test('alerts: after a node restart its first alerts are not skipped', () => {
  let list = addAlertPage({ alerts: [], lastId: 0 }, { items: [{ id: 9, ts_ms: 5, title: 'old' }], last_id: 9 });
  list = addAlertPage(list, { items: [], last_id: 1 });
  assert.equal(list.lastId, 0);
  list = addAlertPage(list, { items: [{ id: 1, ts_ms: 6, title: 'new' }], last_id: 1 });
  assert.deepEqual([...list.alerts.map(x => x.title)], ['new', 'old']);
  assert.equal(new Set(list.alerts.map(x => x.id)).size, 2);
});
