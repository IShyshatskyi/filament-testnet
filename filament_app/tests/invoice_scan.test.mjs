// A scanned or pasted invoice must reach the Send form whole: amount to the atom, shard, invoice id.
// Run: node --test filament_app/tests/invoice_scan.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src');
const read = f => fs.readFileSync(path.join(SRC, f), 'utf8');
const cut = (s, from, to) => { const i = s.indexOf(from); assert.ok(i >= 0, from); return s.slice(i, s.indexOf(to, i)); };

function load(httpFetch) {
  const code = cut(read('backend.jsx'), 'async function importInvoiceFromUri(', '/**')
    + cut(read('scan-pay-shared.jsx'), 'function atomsToCoinsText(', '/** Mobile camera')
    + 'window.filamentInvoice = { importInvoiceFromUri }; window.parse = parseScannedPaymentText; window.text = atomsToCoinsText;';
  const window = {};
  vm.runInNewContext(code, { window, IS_TAURI: false, httpFetch, encodeURIComponent });
  return window;
}

const TO = 'ab'.repeat(32);
const URI = `hcrn:${TO}?amount=123456712&shard=3&memo=a%26b&invoice_id=AAAA`;
const OLD_URI = `shisha:${TO}?amount=123456712&shard=3&memo=a%26b&invoice_id=AAAA`;

test('browser: the invoice link is sent to the server the way its route reads it', async () => {
  const calls = [];
  const reply = { recipient_hex: TO, amount_atoms: 123456712, shard_id: 3, memo: 'a&b', invoice_id: 'AAAA', f2f_pubkey_hex: '02' };
  const w = load(async (url, opts) => { calls.push([url, opts]); return reply; });
  const parsed = await w.parse(URI);
  const url = new URL(calls[0][0], 'http://f');
  assert.deepEqual([url.pathname, url.searchParams.get('uri'), calls[0][1]], ['/invoice/parse', URI, undefined]);
  assert.deepEqual([parsed.to, parsed.amount_atoms, parsed.shard_id, parsed.invoice_id], [TO, 123456712, 3, 'AAAA']);
});

test('an invoice that cannot be read is refused, not turned into a bare address', async () => {
  const w = load(async () => null);
  assert.equal(await w.parse(URI), null);
  assert.equal(await w.parse(OLD_URI), null);
  assert.equal((await w.parse(`shisha:${TO}`)).to, TO);
  assert.equal((await w.parse(`hcrn:${TO}`)).to, TO);
  assert.equal((await w.parse(TO)).to, TO);
});

test('the amount in the form pays exactly the invoice', () => {
  const { text } = load(async () => null);
  assert.deepEqual([1, 49, 100000000, 123456712, 1000000000, 2100000000000001].map(text),
    ['0.00000001', '0.00000049', '1', '1.23456712', '10', '21000000.00000001']);
  for (const atoms of [1, 49, 123456712, 99999999, 2100000000000001]) assert.equal(Math.round(parseFloat(text(atoms)) * 1e8), atoms);
});

test('Scan to Pay hands the invoice to the Send form, which sends it only to its recipient', () => {
  assert.match(read('view-scan-pay.jsx'), /initialInvoiceId=\{parsed\.invoice_id/);
  assert.match(read('view-scan-pay.jsx'), /initialF2fKey=\{parsed\.f2f_pubkey_hex/);
  const wallet = read('view-wallet.jsx');
  assert.match(wallet, /invoiceProofFor\(initialTo, initialInvoiceId, initialF2fKey, initialAmount\)/);
  assert.match(wallet, /invoiceProof\?\.to === to/);
});
