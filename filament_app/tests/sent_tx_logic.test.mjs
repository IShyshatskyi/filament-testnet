// Rules behind the sent-transaction list and the stuck-transaction drawer.
// Run: node --test filament_app/tests/sent_tx_logic.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { createRequire } from 'node:module';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = p => fs.readFileSync(path.join(ROOT, p), 'utf8');
const sandbox = { ...createRequire(import.meta.url)('../i18n-tools.js').loadI18n('en') };
vm.runInNewContext(read('src/sent-tx-logic.js'), sandbox);
const { normalizeNodeUrl, defaultReplaceNodes, canReplaceNow, sentErrorText, sentReasonText, sentStage } = sandbox;

const nodes = [
  { url: 'http://a:1', submitted: true, ok: true },
  { url: 'http://b:1', submitted: true, ok: false },
  { url: 'http://c:1', submitted: false },
];

test('a replacement does not preselect a node that holds the original', () => {
  assert.deepEqual([...defaultReplaceNodes(nodes, ['pending_too_long'])], ['http://b:1', 'http://c:1']);
  assert.deepEqual([...defaultReplaceNodes(nodes, ['indexer_says_dropped'])], ['http://a:1', 'http://b:1', 'http://c:1']);
});

test('replace needs a preview of this exact fee with unchanged payees and a node', () => {
  const preview = { new_fee_atoms: 3000, payees_unchanged: true };
  assert.equal(canReplaceNow({ preview, fee: 3000, selected: ['x'] }), true);
  assert.equal(canReplaceNow({ preview: null, fee: 3000, selected: ['x'] }), false);
  assert.equal(canReplaceNow({ preview, fee: 3001, selected: ['x'] }), false);
  assert.equal(canReplaceNow({ preview: { ...preview, payees_unchanged: false }, fee: 3000, selected: ['x'] }), false);
  assert.equal(canReplaceNow({ preview, fee: 3000, selected: [] }), false);
});

test('node URLs are normalised and anything but http(s) host[:port] is refused', () => {
  assert.equal(normalizeNodeUrl(' HTTP://Node.Example:18180/ '), 'http://node.example:18180');
  for (const bad of ['', 'node:18180', 'ftp://x', 'http://u@host', 'http://host/path', 'javascript:alert(1)']) {
    assert.equal(normalizeNodeUrl(bad), null, bad);
  }
});

test('codes and reasons become sentences; an unknown code shows the node text', () => {
  assert.equal(sentErrorText('fee_too_low', 'x', 1500), 'The fee must be at least 1500 atoms');
  assert.doesNotMatch(sentErrorText('change_too_small', 'change_too_small'), /_/);
  assert.equal(sentErrorText('something_new', 'node said no'), 'node said no');
  assert.equal(sentReasonText('pending_too_long', 1260), 'Not in a block after 21 minutes');
  assert.equal(sentStage('stuck').label, 'Stuck');
  assert.equal(sentStage('nonsense').label, 'Unknown');
});

test('the demo list is only wired when there is no node', () => {
  assert.match(read('src/backend.jsx'), /: FILAMENT_API_URL \? \{[\s\S]*?\} : makeMockSent\(\);/);
});
