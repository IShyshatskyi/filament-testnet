// A contact card is read with hcrn: and with the older scheme. The page does not invent an address from another scheme.
// Run: node --test filament_app/tests/contact_scheme.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/view-contacts.jsx');
const source = fs.readFileSync(SRC, 'utf8');
const start = source.indexOf('function contactPreview(');
const end = source.indexOf('async function readQrText(', start);
assert.ok(start >= 0 && end > start);
const sandbox = { URLSearchParams };
vm.runInNewContext(source.slice(start, end) + '\nthis.contactPreview = contactPreview;', sandbox);

const ADDR = 'ab'.repeat(32);

test('a card written with either scheme is read, and the address is kept', () => {
  for (const scheme of ['hcrn:', 'shisha:', 'HCRN:', 'SHISHA:']) {
    const preview = sandbox.contactPreview(`${scheme}?addr=${ADDR}&name=Ada&shard=3`);
    assert.equal(preview.address, ADDR);
    assert.equal(preview.name, 'Ada');
    assert.equal(preview.uri.startsWith(scheme), true);
  }
});

test('another scheme, or a short address, is not a contact card', () => {
  assert.equal(sandbox.contactPreview(`bitcoin:?addr=${ADDR}`), null);
  assert.equal(sandbox.contactPreview('hcrn:?addr=abcd'), null);
  assert.equal(sandbox.contactPreview(''), null);
});

test('the contact dialog imports the card the preview accepted', () => {
  assert.match(source, /importContactFromQr\(preview\.uri\)/);
});
