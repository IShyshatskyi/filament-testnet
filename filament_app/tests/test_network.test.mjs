// The testnet label: shown for every network but mainnet, never before the network is known.
// Run: node --test filament_app/tests/test_network.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const sandbox = {};
vm.runInNewContext(fs.readFileSync(new URL('../src/test-network.js', import.meta.url), 'utf8'), sandbox);
const { isTestNetwork, networkDisplayName, appWindowTitle } = sandbox;

test('every network but mainnet is a test network; an unknown one is not claimed', () => {
  for (const n of ['testnet1', 'testnet2', 'testnet3', 'testnet-stress', 'devnet', 'custom']) assert.equal(isTestNetwork(n), true, n);
  for (const n of ['mainnet', 'Mainnet', null, undefined, '']) assert.equal(isTestNetwork(n), false, String(n));
});

test('names and window title', () => {
  assert.equal(networkDisplayName('testnet1'), 'Testnet 1');
  assert.equal(networkDisplayName('testnet-stress'), 'Testnet stress');
  assert.equal(networkDisplayName('devnet'), 'Devnet');
  assert.equal(appWindowTitle('testnet2'), 'Filament Testnet — HCRN');
  assert.equal(appWindowTitle('devnet'), 'Filament (Devnet) — HCRN');
  assert.equal(appWindowTitle('mainnet'), 'Filament — HCRN');
  assert.equal(appWindowTitle(null), 'Filament — HCRN');
});
