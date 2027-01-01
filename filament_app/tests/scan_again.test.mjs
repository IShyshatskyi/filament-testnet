// A second scan must not keep the amount of the first one (CR-81).
// Run: node --test filament_app/tests/scan_again.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src');
const read = f => fs.readFileSync(path.join(SRC, f), 'utf8');

test('Scan to Pay: every scan starts a fresh Send form', () => {
  const s = read('view-scan-pay.jsx');
  assert.match(s, /setParsed\(result\);\s*setScanNo\(n => n \+ 1\)/);
  assert.match(s, /<WalletSend\s+key=\{scanNo\}/);
});

// The scan handler of the Send tab, run with stand-ins for React and the link reader.
function sendTab() {
  const s = read('view-wallet.jsx');
  const i = s.indexOf('  const scannedAmount = ');
  const j = s.indexOf('  };', i) + 4;
  const form = { amount: '' };
  const none = () => {};
  const ctx = {
    React: { useRef: v => ({ current: v }) }, form,
    parseScannedPaymentText: async p => p, atomsToCoinsText: a => String(a / 1e8),
    setTo: none, setShardId: none, setInvoiceProof: none, invoiceProofFor: none,
    setAmount: f => { form.amount = typeof f === 'function' ? f(form.amount) : f; },
  };
  vm.runInNewContext(s.slice(i, j) + '\nform.scan = onScanned;', ctx);
  return form;
}

test('Send tab: an address without an amount drops the scanned amount', async () => {
  const f = sendTab();
  await f.scan({ to: 'a', amount_atoms: 1250000000 });
  assert.equal(f.amount, '12.5');
  await f.scan({ to: 'b', amount_atoms: 0 });
  assert.equal(f.amount, '');
});

test('Send tab: an amount the user typed stays when an address is scanned', async () => {
  const f = sendTab();
  f.amount = '3';
  await f.scan({ to: 'a', amount_atoms: 0 });
  assert.equal(f.amount, '3');
  await f.scan({ to: 'b', amount_atoms: 200000000 });
  f.amount = '7';
  await f.scan({ to: 'c', amount_atoms: 0 });
  assert.equal(f.amount, '7');
});
