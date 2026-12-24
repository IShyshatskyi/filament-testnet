// Messages view: the service answers { messages: [...] } and { pubkey }, so the view must unwrap both.
// Before Dec 24, 2026 it did not: the inbox was always empty and the Identity tab blanked the app.
// Run: node --test filament_app/tests/messages_shape.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const read = f => fs.readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');

test('the Messages view unwraps what the service sends', () => {
  const backend = read('backend.jsx');
  assert.match(backend, /return \{ messages: buildF2fMessages/);
  assert.match(backend, /return \{ pubkey: MOCK_F2F_PUBKEY \}/);
  const view = read('view-messages.jsx');
  assert.match(view, /setMessages\(r\?\.messages \|\| \[\]\)/);
  assert.match(view, /setPubkey\(r\?\.pubkey \|\| null\)/);
});
