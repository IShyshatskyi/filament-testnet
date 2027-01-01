// src/qr-encode.js: QR code generator (ISO/IEC 18004), byte mode, versions 1 to 40, no library.
// `encodeQR(text)` returns the modules as rows of booleans (true = dark), without the quiet zone. Error correction is
// level M, or L for a text that does not fit at M. A text over 2,953 bytes throws.
// tests/qr_encode.test.mjs reads the codes back.

// Error-correction codewords per block, and number of blocks, by version (index 0 is unused).
const QR_ECC = {
  M: {
    bits: 0,
    perBlock: [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28],
    blocks: [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49],
  },
  L: {
    bits: 1,
    perBlock: [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30],
    blocks: [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25],
  },
};

const QR_MASKS = [
  (r, c) => (r + c) % 2 === 0,
  r => r % 2 === 0,
  (r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => (r * c) % 2 + (r * c) % 3 === 0,
  (r, c) => ((r * c) % 2 + (r * c) % 3) % 2 === 0,
  (r, c) => ((r + c) % 2 + (r * c) % 3) % 2 === 0,
];

/** Modules left for data and error correction once the fixed patterns are drawn, in whole codewords. */
function qrCodewords(version) {
  let bits = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const n = Math.floor(version / 7) + 2;
    bits -= (25 * n - 10) * n - 55;
    if (version >= 7) bits -= 36;
  }
  return Math.floor(bits / 8);
}

function qrDataCodewords(version, ecc) {
  return qrCodewords(version) - ecc.perBlock[version] * ecc.blocks[version];
}

/** Row and column centres of the alignment patterns. */
function qrAlignment(version) {
  if (version === 1) return [];
  const n = Math.floor(version / 7) + 2;
  const step = version === 32 ? 26 : Math.ceil((version * 4 + 4) / (n * 2 - 2)) * 2;
  const out = [6];
  for (let pos = version * 4 + 10; out.length < n; pos -= step) out.splice(1, 0, pos);
  return out;
}

/** Product in GF(256) with the QR polynomial 0x11D. */
function qrMul(a, b) {
  let z = 0;
  for (let i = 7; i >= 0; i--) z = ((z << 1) ^ ((z >>> 7) * 0x11D)) ^ (((b >>> i) & 1) * a);
  return z;
}

/** Generator polynomial with `degree` roots, highest power left out. */
function qrGenerator(degree) {
  const poly = new Array(degree).fill(0);
  poly[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      poly[j] = qrMul(poly[j], root);
      if (j + 1 < degree) poly[j] ^= poly[j + 1];
    }
    root = qrMul(root, 2);
  }
  return poly;
}

function qrRemainder(data, generator) {
  const rest = generator.map(() => 0);
  for (const byte of data) {
    const factor = byte ^ rest.shift();
    rest.push(0);
    generator.forEach((coef, i) => { rest[i] ^= qrMul(coef, factor); });
  }
  return rest;
}

/** The data split into blocks, each with its error correction, interleaved as the standard orders them. */
function qrInterleave(data, version, ecc) {
  const count = ecc.blocks[version], eccLen = ecc.perBlock[version], total = qrCodewords(version);
  const shortBlocks = count - total % count;
  const shortLen = Math.floor(total / count) - eccLen;
  const generator = qrGenerator(eccLen);
  const blocks = [];
  for (let i = 0, at = 0; i < count; i++) {
    const part = data.slice(at, at += shortLen + (i < shortBlocks ? 0 : 1));
    blocks.push({ part, ecc: qrRemainder(part, generator) });
  }
  const out = [];
  for (let i = 0; i <= shortLen; i++) for (const b of blocks) if (i < b.part.length) out.push(b.part[i]);
  for (let i = 0; i < eccLen; i++) for (const b of blocks) out.push(b.ecc[i]);
  return out;
}

/** The standard's four penalty rules; the mask with the lowest sum is the easiest to read. */
function qrPenalty(m) {
  const size = m.length;
  let sum = 0, dark = 0;
  const finder = [true, false, true, true, true, false, true];
  for (const at of [(i, j) => m[i][j], (i, j) => m[j][i]]) {
    for (let i = 0; i < size; i++) {
      let run = 0;
      for (let j = 0; j < size; j++) {
        run = j > 0 && at(i, j) === at(i, j - 1) ? run + 1 : 1;
        if (run === 5) sum += 3; else if (run > 5) sum += 1;
        if (j + 7 <= size && finder.every((v, k) => at(i, j + k) === v)) {
          const light = (from, to) => { for (let k = from; k < to; k++) if (k >= 0 && k < size && at(i, k)) return false; return true; };
          if (light(j - 4, j) || light(j + 7, j + 11)) sum += 40;
        }
      }
    }
  }
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) {
    if (m[r][c]) dark++;
    if (r + 1 < size && c + 1 < size && m[r][c] === m[r][c + 1] && m[r][c] === m[r + 1][c] && m[r][c] === m[r + 1][c + 1]) sum += 3;
  }
  return sum + Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
}

function encodeQR(text) {
  const bytes = [...new TextEncoder().encode(String(text))];

  // The smallest version that holds the text, at level M before level L.
  const lengthBits = v => (v < 10 ? 8 : 16);
  let version = 0, ecc = null;
  for (const level of [QR_ECC.M, QR_ECC.L]) {
    for (let v = 1; v <= 40 && !ecc; v++) {
      if (4 + lengthBits(v) + bytes.length * 8 <= qrDataCodewords(v, level) * 8) { version = v; ecc = level; }
    }
  }
  if (!ecc) throw new Error('text too long for a QR code');

  const bits = [];
  const push = (value, len) => { for (let i = len - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
  const capacity = qrDataCodewords(version, ecc) * 8;
  push(0b0100, 4);                       // byte mode
  push(bytes.length, lengthBits(version));
  bytes.forEach(b => push(b, 8));
  push(0, Math.min(4, capacity - bits.length));
  push(0, (8 - bits.length % 8) % 8);
  for (let pad = 0xEC; bits.length < capacity; pad ^= 0xEC ^ 0x11) push(pad, 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  const codewords = qrInterleave(data, version, ecc);

  const size = version * 4 + 17;
  const modules = Array.from({ length: size }, () => new Array(size).fill(false));
  const fixed = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (r, c, dark) => { modules[r][c] = !!dark; fixed[r][c] = true; };

  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [r, c] of [[3, 3], [3, size - 4], [size - 4, 3]]) {
    for (let dr = -4; dr <= 4; dr++) for (let dc = -4; dc <= 4; dc++) {
      const d = Math.max(Math.abs(dr), Math.abs(dc));
      if (r + dr >= 0 && r + dr < size && c + dc >= 0 && c + dc < size) set(r + dr, c + dc, d !== 2 && d !== 4);
    }
  }
  const align = qrAlignment(version), last = align.length - 1;
  align.forEach((r, i) => align.forEach((c, j) => {
    if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return;   // a finder is there
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) set(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
  }));

  const drawFormat = mask => {
    const value = (ecc.bits << 3) | mask;
    let rem = value;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const f = ((value << 10) | rem) ^ 0x5412;
    const bit = i => (f >>> i) & 1;
    for (let i = 0; i <= 5; i++) set(i, 8, bit(i));
    set(7, 8, bit(6)); set(8, 8, bit(7)); set(8, 7, bit(8));
    for (let i = 9; i < 15; i++) set(8, 14 - i, bit(i));
    for (let i = 0; i < 8; i++) set(8, size - 1 - i, bit(i));
    for (let i = 8; i < 15; i++) set(size - 15 + i, 8, bit(i));
    set(size - 8, 8, true);              // always dark
  };
  drawFormat(0);                         // reserves the modules; the real mask follows
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1F25);
    const v = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + i % 3, b = Math.floor(i / 3);
      set(b, a, (v >>> i) & 1); set(a, b, (v >>> i) & 1);
    }
  }

  // Codewords run in two-module columns from the right, up and down in turn; column 6 is the timing pattern.
  let next = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = ((right + 1) & 2) === 0 ? size - 1 - step : step;
      for (const c of [right, right - 1]) {
        if (fixed[r][c] || next >= codewords.length * 8) continue;
        modules[r][c] = ((codewords[next >>> 3] >>> (7 - (next & 7))) & 1) === 1;
        next++;
      }
    }
  }

  const applyMask = mask => {
    for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (!fixed[r][c] && QR_MASKS[mask](r, c)) modules[r][c] = !modules[r][c];
  };
  let best = 0, lowest = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    applyMask(mask); drawFormat(mask);
    const p = qrPenalty(modules);
    if (p < lowest) { lowest = p; best = mask; }
    applyMask(mask);                     // the same mask again takes it off
  }
  applyMask(best); drawFormat(best);
  return modules;
}
