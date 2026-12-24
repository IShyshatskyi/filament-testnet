// Merchant inbox / Accept v0 — live must not invent mock Incoming or Accept rows.
// Run: node --test filament_app/tests/merchant_inbox_live.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const en = JSON.parse(read('src/locales/en.json'));

test('backend exposes merchant inbox and agreements APIs', () => {
  const backend = read('src/backend.jsx');
  assert.match(backend, /merchantInbox:\s*\(\)\s*=>\s*acctEscrowCall\('\/ipp\/merchant\/inbox'/);
  assert.match(backend, /agreementsList:\s*\(\)\s*=>\s*acctEscrowCall\('\/ipp\/merchant\/agreements'/);
  assert.match(backend, /agreementsPut:/);
  assert.match(backend, /agreementsDelete:/);
});

test('ipp-shared maps inbox rows without inventing disputed/fiat_paid', () => {
  const shared = read('src/ipp-shared.jsx');
  assert.match(shared, /function ippLiveIncomingFromInbox\(/);
  assert.match(shared, /local_status === 'delivery_confirmed'/);
  assert.match(shared, /providerStep: delivered \? 'released' : 'committed'/);
  assert.doesNotMatch(shared, /ippLiveIncomingFromInbox[\s\S]{0,800}providerStep: 'disputed'/);
  assert.doesNotMatch(shared, /ippLiveIncomingFromInbox[\s\S]{0,800}fiat_paid/);
});

test('Incoming live path uses merchantInbox, never IPP_INCOMING_MOCK', () => {
  const providers = read('src/view-providers.jsx');
  assert.match(providers, /filamentIpp\.merchantInbox/);
  assert.match(providers, /ippLiveIncomingFromInbox/);
  assert.match(providers, /'ipp\.inbox\.none'/);
  assert.match(en['ipp.inbox.none'], /No verified incoming payments yet/);
  assert.match(providers, /deliveryConfirm/);
  const liveGuard = providers.indexOf('function IppIncomingTab');
  const mockKpi = providers.indexOf("KPI label={tr('ipp.kpi.disputed')}");
  // Disputed KPI is mock-only (after the live return).
  assert.ok(liveGuard >= 0 && mockKpi > liveGuard);
  assert.match(providers, /IppLiveAgreementsTab/);
  assert.match(providers, /agreementsList/);
  assert.match(providers, /agreementsPut/);
  // Live Accept returns IppLiveAgreementsTab; IPP_MERCHANT_MOCK stays on the mock-only path.
  assert.match(providers, /if \(live\) \{\s*return <IppLiveAgreementsTab/);
  const liveAgreements = providers.indexOf('function IppLiveAgreementsTab');
  const mockMerchantInit = providers.indexOf('useState(IPP_MERCHANT_MOCK)');
  assert.ok(liveAgreements >= 0 && mockMerchantInit > liveAgreements);
});

test('live banner names Incoming and Accept as live', () => {
  const live = read('src/ipp-live.jsx');
  assert.match(live, /'ipp\.live\.banner'/);
  assert.match(en['ipp.live.banner'], /Incoming, and Accept are live/);
  assert.doesNotMatch(live, /Incoming and Accept[\s\S]{0,40}stay empty/);
});
