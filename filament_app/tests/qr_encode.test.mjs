// The QR codes of the page are read back from their modules (CR-77).
// Run: node --test filament_app/tests/qr_encode.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const sandbox = { TextEncoder };
vm.runInNewContext(fs.readFileSync(new URL('../src/qr-encode.js', import.meta.url), 'utf8'), sandbox);
const { encodeQR, qrAlignment, qrCodewords } = sandbox;
const { QR_ECC, QR_MASKS } = vm.runInNewContext('({ QR_ECC, QR_MASKS })', sandbox);

// GF(256) by tables, apart from the encoder's own product.
const EXP = [], LOG = [];
for (let i = 0, v = 1; i < 255; i++) { EXP[i] = v; LOG[v] = i; v = v & 128 ? (v << 1) ^ 285 : v << 1; }
const mul = (a, b) => (a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0);

/** Reads a code the way a scanner does: format, unmask, codewords, blocks, check of every block, text. */
function readQR(m) {
  const size = m.length, version = (size - 17) / 4;
  const bit = (r, c) => (m[r][c] ? 1 : 0);
  let format = 0;
  for (const [r, c] of [[8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]]) format = (format << 1) | bit(r, c);
  format ^= 0x5412;
  const ecc = { 0: QR_ECC.M, 1: QR_ECC.L }[format >>> 13], mask = QR_MASKS[(format >>> 10) & 7];

  const align = qrAlignment(version);
  const isFixed = (r, c) => {
    if (r === 6 || c === 6) return true;
    if ((r < 9 && c < 9) || (r < 9 && c >= size - 8) || (r >= size - 8 && c < 9)) return true;
    if (version >= 7 && ((r < 6 && c >= size - 11) || (c < 6 && r >= size - 11))) return true;
    return align.some(a => align.some(b => Math.abs(r - a) <= 2 && Math.abs(c - b) <= 2
      && !((a === 6 && b === 6) || (a === 6 && b === size - 7) || (a === size - 7 && b === 6))));
  };
  const bits = [];
  let up = true;
  for (let right = size - 1; right > 0; right -= 2, up = !up) {
    if (right === 6) right--;
    for (let k = 0; k < size; k++) {
      const r = up ? size - 1 - k : k;
      for (const c of [right, right - 1]) if (!isFixed(r, c)) bits.push(bit(r, c) ^ (mask(r, c) ? 1 : 0));
    }
  }
  const total = Math.floor(bits.length / 8);
  assert.equal(total, qrCodewords(version), 'room for codewords');
  const words = Array.from({ length: total }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8).join(''), 2));

  const count = ecc.blocks[version], eccLen = ecc.perBlock[version];
  const dataTotal = total - count * eccLen, long = dataTotal % count, shortLen = Math.floor(dataTotal / count);
  const blocks = Array.from({ length: count }, () => []);
  let at = 0;
  for (let i = 0; i <= shortLen; i++) blocks.forEach((b, k) => { if (i < shortLen || k >= count - long) b.push(words[at++]); });
  const data = blocks.flatMap(b => [...b]);
  for (let i = 0; i < eccLen; i++) blocks.forEach(b => b.push(words[at++]));
  for (const b of blocks) for (let root = 0; root < eccLen; root++) {
    assert.equal(b.reduce((sum, w) => mul(sum, EXP[root]) ^ w, 0), 0, 'error correction');
  }

  const stream = data.map(w => w.toString(2).padStart(8, '0')).join('');
  const lenBits = version < 10 ? 8 : 16;
  assert.equal(stream.slice(0, 4), '0100');
  const len = parseInt(stream.slice(4, 4 + lenBits), 2);
  const bytes = Array.from({ length: len }, (_, i) => parseInt(stream.slice(4 + lenBits + i * 8, 12 + lenBits + i * 8), 2));
  return new TextDecoder().decode(new Uint8Array(bytes));
}

const address = '3f9a'.repeat(6) + 'c1'.repeat(20);

test('an address, a contact card and a long invoice link can be read back', () => {
  const card = `shisha:contact?v=1&addr=${address}&name=${encodeURIComponent('Zoë')}`;
  const invoice = `shisha:${address}?amount=1250000000&shard=2&memo=${'Coffee%20'.repeat(12)}&expiry=5144&id=AAECAwQFBgcICQoLDA0ODw&f2f=02${'ab'.repeat(32)}`;
  for (const text of [address, card, invoice, 'Ünïcode ☕ 二维码']) assert.equal(readQR(encodeQR(text)), text);
});

test('two addresses with the same start give different codes', () => {
  const other = address.slice(0, 63) + (address[63] === '0' ? '1' : '0');
  assert.notDeepEqual(encodeQR(address), encodeQR(other));
});

test('every version, up to the longest text, reads back', () => {
  const seen = new Set();
  for (let n = 1; n <= 2953; n += n < 300 ? 7 : 44) {
    const text = Array.from({ length: n }, (_, i) => String.fromCharCode(33 + (i * 7 + n) % 90)).join('');
    const m = encodeQR(text);
    seen.add((m.length - 17) / 4);
    assert.equal(readQR(m), text);
  }
  assert.ok(seen.size >= 35, `${seen.size} versions`);
  assert.equal(readQR(encodeQR('x'.repeat(2953))).length, 2953);
  assert.throws(() => encodeQR('x'.repeat(2954)), /too long/);
});
