// Live tips: n/a until the node reports a height; the demo baseline stays in mock rows.
// Run: node --test filament_app/tests/ipp_live_tips.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const shared = read('src/ipp-shared.jsx');

// Top-level `function name(...) { ... }` source, up to the first closing brace at column 0.
function fnSource(src, name) {
  const start = src.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `${name} not found`);
  const end = src.indexOf('\n}\n', start);
  return src.slice(start, end + 2);
}

const helpers = new Function(`
  const IPP_TIPS_DEFAULT = { beacon: 134_202, shards: {} };
  const IPP_ATOMS = 1e8;
  const shortHash = (h) => h.slice(0, 8);
  ${fnSource(shared, 'ippTipsFromState')}
  ${fnSource(shared, 'ippTip')}
  ${fnSource(shared, 'ippMockTip')}
  ${fnSource(shared, 'ippLiveIncomingFromInbox')}
  return { ippTipsFromState, ippTip, ippMockTip, ippLiveIncomingFromInbox };
`)();

test('no chains reported: every live tip is null', () => {
  const tips = helpers.ippTipsFromState({ chains: [] });
  assert.equal(helpers.ippTip(tips, true, null), null);
  assert.equal(helpers.ippTip(tips, false, 3), null);
  assert.equal(helpers.ippTip(helpers.ippTipsFromState(null), true, null), null);
});

test('reported heights come through; a missing shard is null, not beacon * 16', () => {
  const tips = helpers.ippTipsFromState({ chains: [
    { is_beacon: true, height: 900, chain_id: 0 },
    { is_beacon: false, height: 77, chain_id: 1 },
  ] });
  assert.equal(helpers.ippTip(tips, true, null), 900);
  assert.equal(helpers.ippTip(tips, false, 0), 77);
  assert.equal(helpers.ippTip(tips, false, 5), null);
});

test('the demo baseline is only reachable through ippMockTip', () => {
  const empty = helpers.ippTipsFromState({});
  assert.equal(helpers.ippMockTip(empty, true, null), 134_202);
  assert.equal(helpers.ippMockTip(empty, false, 2), 134_202 * 16);
  assert.doesNotMatch(fnSource(shared, 'ippTip'), /IPP_TIPS_DEFAULT|\* 16/);
  assert.doesNotMatch(fnSource(shared, 'ippTipsFromState'), /IPP_TIPS_DEFAULT\.beacon/);
});

test('inbox rows fall back to the tip verified at check time, else n/a', () => {
  const row = (chain_id, tip_at_check) => ({
    payment_request_id: 'r', provider_pk_hex: 'ab'.repeat(32), sender_pk_hex: 'cd'.repeat(32),
    provider_url: 'https://p.example', local_status: 'verified', tip_at_check,
    commitment: { chain_id, amount_atoms: 1e8, fee_atoms: 0, settlement: 'crypto' },
  });
  const none = helpers.ippTipsFromState({ chains: [] });
  assert.equal(helpers.ippLiveIncomingFromInbox([row(0, 41)], none)[0].tipHeight, 41);
  assert.equal(helpers.ippLiveIncomingFromInbox([row(0, undefined)], none)[0].tipHeight, null);
  const live = helpers.ippTipsFromState({ chains: [{ is_beacon: true, height: 50, chain_id: 0 }] });
  assert.equal(helpers.ippLiveIncomingFromInbox([row(0, 41)], live)[0].tipHeight, 50);
});

test('an inbox row shows what the nodes say about its payment (CR-142)', () => {
  const none = helpers.ippTipsFromState({ chains: [] });
  const map = (on_chain, local_status = 'verified') => helpers.ippLiveIncomingFromInbox([{
    payment_request_id: 'r', provider_pk_hex: 'ab'.repeat(32), sender_pk_hex: 'cd'.repeat(32), provider_url: 'https://p.example',
    local_status, on_chain, commitment: { chain_id: 1, amount_atoms: 1e8, fee_atoms: 0, settlement: 'crypto' },
  }], none)[0];
  const early = map({ state: 'received', height: 70, confirmations: 3, final: false });
  assert.deepEqual([early.providerStep, early.chainStep, early.paidHeight, early.confirmations], ['released', 'in_block', 70, 3]);
  assert.equal(map({ state: 'received', height: 70, confirmations: 300, final: true }).chainStep, 'confirmed');
  for (const state of ['pending', 'unknown', 'spent_elsewhere']) {
    const r = map({ state });
    assert.deepEqual([r.providerStep, r.chainStep, r.onChain], ['committed', null, state], state);
  }
  // A service that does not report it: not known, never "received".
  assert.deepEqual([map(undefined).onChain, map(undefined).chainStep], ['unknown', null]);
  // "No longer completes" needs the nodes to say the payment is not on chain.
  assert.match(shared, /const settleLapsed = pastSettle && pay\.onChain === 'pending';/);
});

test('live open dialog refuses a policy-only open without a verified tip', () => {
  const live = read('src/ipp-live.jsx');
  assert.match(live, /const unlockH = tip == null \? null : tip \+ Number\(lock\)/);
  assert.match(live, /disabled=\{!identityOk \|\| !amountOk \|\| !tipOk \|\| busy\}/);
  assert.doesNotMatch(live, /Northwind/);
});

test('peer rows never default to a brand or product name', () => {
  const peers = read('src/peer-trust-ui.jsx');
  assert.doesNotMatch(peers, /\|\| 'ShishaNet'/);
  assert.doesNotMatch(peers, /c\.version \|\| 'Keystone'/);
});

test('a live merchant row past settle-by hides Mark delivered', () => {
  const src = fs.readFileSync(new URL('../src/ipp-shared.jsx', import.meta.url), 'utf8');
  assert.match(src, /pastSettle = merchant && pay\.live && pay\.providerStep === 'committed' && tip != null && tip >= pay\.settleBy/);
  assert.match(src, /!disputed && !pastSettle && pay\.onChain !== 'spent_elsewhere' && pay\.providerStep === 'committed'/);
  assert.match(src, /tipFromCheck: nodeTip == null && tip != null/);
});

test('Accept tab: no window.confirm, labelled actions column, key hint', () => {
  const src = fs.readFileSync(new URL('../src/view-providers.jsx', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /window\.confirm/);
  assert.match(src, /<th scope=\"col\">\{tr\('inv\.col\.actions'\)\}<\/th>/);
  assert.match(src, /aria-invalid=\{pkBad\}/);
  assert.match(src, /\$\{id\}-notes/);
});
