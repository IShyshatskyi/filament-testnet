// Live Scan & Pay: prepaid escrows via filamentIpp.pay (no mock invent).
// Run: node --test filament_app/tests/sam_scan_pay_live.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');

test('IppLiveScanPayOffer maps live balances and calls filamentIpp.pay', () => {
  const shared = read('src/ipp-shared.jsx');
  assert.match(shared, /function ippLiveScanOptions\(/);
  assert.match(shared, /function IppLiveScanPayOffer\(/);
  assert.match(shared, /window\.filamentIpp\.pay\(/);
  assert.match(shared, /payment_request_id/);
  assert.match(shared, /IPP_SCAN_FEE_ATOMS/);
  assert.match(shared, /tr\('offer\.copy'\)/);
});

test('ViewScanPay passes merchantTo and requestId into IppScanPayOffer', () => {
  const scan = read('src/view-scan-pay.jsx');
  assert.match(scan, /merchantTo=\{parsed\.to\}/);
  assert.match(scan, /requestId=\{parsed\.invoice_id/);
});

test('live path never falls through to IPP_SCAN_ACCEPTS mock providers', () => {
  const shared = read('src/ipp-shared.jsx');
  assert.match(shared, /function IppLiveScanPayOffer/);
  assert.match(shared, /const IPP_SCAN_ACCEPTS/);
  // IppScanPayOffer early-returns to live when a backend URL is set.
  const scanOffer = shared.indexOf('function IppScanPayOffer');
  const liveReturn = shared.indexOf('<IppLiveScanPayOffer', scanOffer);
  const mockOptions = shared.indexOf('ippScanOptions(shardId, amount, tips)', scanOffer);
  assert.ok(scanOffer >= 0 && liveReturn > scanOffer && mockOptions > liveReturn);
});
