// Live Filament must not invent Northwind/Lumen prepaid next to a real wallet.
// Run: node --test filament_app/tests/ipp_prepaid_live.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const en = JSON.parse(read('src/locales/en.json'));

test('useIppPrepaidBalances is the shared prepaid source', () => {
  const shared = read('src/ipp-shared.jsx');
  assert.match(shared, /function useIppPrepaidBalances\(/);
  assert.match(shared, /function ippLiveBalance\(/);
  assert.match(shared, /IppWalletSummary[\s\S]*useIppPrepaidBalances\(state\)/);
  // Live Scan&Pay uses real escrows (IppLiveScanPayOffer), never IPP_PROVIDERS_MOCK.
  assert.match(shared, /state\._backendUrl/);
  assert.match(shared, /function IppLiveScanPayOffer/);
  assert.match(shared, /filamentIpp\.pay/);
  assert.doesNotMatch(shared, /not offered against a live node/);
});

test('Providers Balances use the shared hook (no empty→mock ternary)', () => {
  const providers = read('src/view-providers.jsx');
  assert.match(providers, /useIppPrepaidBalances\(state\)/);
  assert.doesNotMatch(providers, /liveBalances !== null/);
  assert.doesNotMatch(providers, /live \? liveBalances : mockBalances/);
});

test('ipp-live banner honesty; balance mapper lives in shared', () => {
  const live = read('src/ipp-live.jsx');
  assert.match(live, /ippLiveBalance \/ useIppPrepaidBalances live in ipp-shared/);
  assert.doesNotMatch(live, /function ippLiveBalance\(/);
  assert.match(live, /'ipp\.live\.banner'/);
  assert.match(en['ipp.live.banner'], /Balances, Payments, Providers, Incoming, and Accept are live/);
  assert.match(en['ipp.live.banner'], /local inbox and agreements/);
});

test('Providers tab never paints IPP_PROVIDERS_MOCK while live', () => {
  const providers = read('src/view-providers.jsx');
  assert.match(providers, /function IppProvidersTab\(\{ role = 'payer', live = false/);
  assert.match(providers, /if \(live\)/);
  // Live path uses Filament GET /sam/slots — never IPP_PROVIDERS_MOCK.
  assert.match(providers, /filamentSam\.slots/);
  assert.match(providers, /'ipp\.sam\.none'/);
  assert.match(en['ipp.sam.none'], /No occupied SAM slots in the trusted epoch yet/);
  assert.match(providers, /<IppProvidersTab role=\{role\} live=\{live\}/);
  // Mock cards stay behind the live guard (still used offline).
  const liveGuardIdx = providers.indexOf('if (live)');
  const mockMapIdx = providers.indexOf('IPP_PROVIDERS_MOCK.map');
  assert.ok(liveGuardIdx >= 0 && mockMapIdx > liveGuardIdx);
});

// NH-D: held payments, last pay height and the merchant check read backend values only.
test('live balance carries held payments and the last pay height from the backend', () => {
  const shared = read('src/ipp-shared.jsx');
  assert.match(shared, /tipHeight: v\.tip_height \?\? null, lastPayTip: v\.last_pay_tip \?\? null/);
  assert.match(shared, /p\.state === 'spent' \? 'paid' : 'reserved'/);
  const providers = read('src/view-providers.jsx');
  // A live row never falls back to a guessed tip.
  assert.match(providers, /const tip = bal\.live \? bal\.tipHeight : ippMockTip\(/);
  assert.match(providers, /'ipp\.lastPay\.left'/);
  assert.match(en['ipp.lastPay.left'], /Instant payments until/);
  const live = read('src/ipp-live.jsx');
  for (const st of ['unanswered', 'held', 'releasing', 'late', 'at_risk', 'recoverable', 'spent', 'unknown']) {
    assert.match(live, new RegExp(`\\b${st}: '`), st);
    assert.ok(en[`ipp.held.state.${st}`], st);
  }
  assert.match(live, /window\.filamentIpp\.merchantCheck\(/);
  assert.match(live, /window\.filamentIpp\.dispute\(/);
});
