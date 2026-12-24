// F-SSE-1 regression (Nov 29, 2026): the browser build subscribed to divergence SSE types that had no
// listener Set, so `_sseListeners[type].add(...)` threw on first paint and the UI stayed on "Loading…".
// Run: node --test filament_app/tests/sse_listeners.test.mjs   (no dependencies; Node >= 18)
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const backend = read('src/backend.jsx');

function listenerKeys(src) {
  const m = src.match(/const _sseListeners = \{([\s\S]*?)\n\};/);
  assert.ok(m, '_sseListeners table not found');
  return [...m[1].matchAll(/^\s*([a-z_0-9]+)\s*:\s*new Set\(\)/gm)].map((x) => x[1]);
}

// Every SSE type the UI subscribes to, in any source file.
function subscribedTypes() {
  const out = new Set();
  for (const f of fs.readdirSync(path.join(ROOT, 'src')).filter((n) => n.endsWith('.jsx'))) {
    for (const m of read(`src/${f}`).matchAll(/_useSSEEvent\(\s*'([a-z_0-9]+)'/g)) out.add(m[1]);
  }
  return out;
}

// Types the Rust server puts on the stream.
function serverTypes() {
  const rs = fs.readFileSync(path.join(ROOT, '..', 'crates/filament/src/mmr_client/filament_server.rs'), 'utf8');
  return new Set([...rs.matchAll(/"type":\s*"([a-z_0-9]+)"/g)].map((m) => m[1]));
}

test('every subscribed SSE type has a listener Set', () => {
  const keys = new Set(listenerKeys(backend));
  const missing = [...subscribedTypes()].filter((t) => !keys.has(t));
  assert.deepEqual(missing, [], `subscribed without a Set (crashes first paint): ${missing}`);
});

test('every type the server streams is either handled or listed as ignored', () => {
  // Streamed but not consumed by this UI today. Adding a consumer means adding the type to the table.
  const IGNORED = new Set(['escrow_funding']);
  const keys = new Set(listenerKeys(backend));
  const unhandled = [...serverTypes()].filter((t) => !keys.has(t) && !IGNORED.has(t));
  assert.deepEqual(unhandled, [], `server streams types the UI does not know: ${unhandled}`);
});

test('the subscribe helpers create a missing Set instead of throwing', () => {
  const guards = backend.match(/if \(!_sseListeners\[type\]\) _sseListeners\[type\] = new Set\(\);/g) || [];
  assert.ok(guards.length >= 2, 'both _useSSEEvent and the imperative subscriber must guard');
});

test('index.html is the build of src/ (so it has the same listener table)', () => {
  const r = spawnSync(process.execPath, ['build.js', '--check'], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
