// Every control that pays reaches /wallet/send. None stops after signing.
// Run: node --test filament_app/tests/send_reaches_wallet.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

// Tauri drops fields a command does not declare, without an error. The public repository has the page without
// the desktop app, so this part runs only where its code is present.
function desktopDeclares(fields) {
  if (!fs.existsSync(path.join(ROOT, 'src-tauri'))) return;
  const args = read('src-tauri/src/commands.rs').split('pub struct SendArgs {')[1].split('\n}')[0];
  for (const f of fields) assert.match(args, new RegExp(`pub ${f}:`));
}

const src = fs.readdirSync(path.join(ROOT, 'src')).filter(f => /\.jsx?$/.test(f)).map(f => read(`src/${f}`)).join('\n');

test('the page has no sign-only payment path', () => {
  assert.equal(src.includes('/wallet/sign'), false);
  assert.match(read('src/backend.jsx'), /\/wallet\/send/);
  assert.match(read('src/backend.jsx'), /send_transaction/);
});

test('Send pays through sendTransactionDetailed, which posts /wallet/send', () => {
  const wallet = read('src/view-wallet.jsx');
  const backend = read('src/backend.jsx');
  assert.match(wallet, /onClick=\{start\}/);
  assert.match(wallet, /sendTransactionDetailed\(to,/);
  assert.match(wallet, /onConfirmed=\{\(\) => \{ setConfirming\(false\); submit\(\); \}\}/);
  const detailed = backend.slice(backend.indexOf('async function sendTransactionDetailed('), backend.indexOf('async function sendTransactionDetailed(') + 1800);
  assert.match(detailed, /\/wallet\/send/);
  assert.match(backend, /'\/wallet\/send' \+ q/);
});

test('Send again rebroadcasts the same transaction and does not build a new payment', () => {
  assert.match(read('src/view-sent-tx.jsx'), /filamentSent\.rebroadcast/);
  assert.match(read('src/backend.jsx'), /\/rebroadcast/);
  assert.doesNotMatch(read('src/view-sent-tx.jsx'), /sendTransaction/);
});

const proofFor = (() => {
  const wallet = read('src/view-wallet.jsx');
  const at = wallet.indexOf('function invoiceProofFor(');
  return new Function(`${wallet.slice(at, wallet.indexOf('\n}', at) + 2)}; return invoiceProofFor;`)();
})();

function loadSend({ IS_TAURI = false, url = null, window = {}, fetch }) {
  const backend = read('src/backend.jsx');
  const part = (from, to) => backend.slice(backend.indexOf(from), backend.indexOf(to, backend.indexOf(from)));
  const code = part('function sendBody(', 'async function sendTransaction(') + part('function repeatOf(', '\n/**') + part('async function sendTransactionDetailed(', '\n/**');
  return new Function('IS_TAURI', 'FILAMENT_API_URL', 'window', 'fetch', 'selectedAccountId', 'acctQuery', `${code}; return sendTransactionDetailed;`)(
    IS_TAURI, url, window, fetch, () => 'main', () => '');
}

test('the desktop app passes the invoice and shows why a payment was refused', async () => {
  const calls = [];
  const invoke = async (cmd, { args }) => { calls.push([cmd, args]); throw 'this invoice already has payments sent from here'; };
  const send = loadSend({ IS_TAURI: true, window: { __TAURI__: { core: { invoke } } } });
  const res = await send('77', 5, 1, 2, { invoice_id: 'abc', f2f_pubkey_hex: '02ff' });
  assert.deepEqual(res, { error: 'this invoice already has payments sent from here', status: 0, repeat: 'invoice' });
  assert.equal(calls[0][0], 'send_transaction');
  assert.deepEqual(calls[0][1], { to: '77', amount_atoms: 5, fee_atoms: 1, shard_id: 2, beacon: false, invoice_id: 'abc', f2f_pubkey_hex: '02ff', account: null });
  desktopDeclares(Object.keys(calls[0][1]));
});

test('an invoice without a merchant key is still paid as an invoice, in the browser and in the desktop app', async () => {
  assert.deepEqual(proofFor('77', 'abc', ''), { to: '77', invoice_id: 'abc', f2f_pubkey_hex: '' });
  assert.equal(proofFor('77', '', '02ff'), null, 'a key without an invoice is no invoice');

  let desktop, browser;
  const viaTauri = loadSend({ IS_TAURI: true, window: { __TAURI__: { core: { invoke: async (_, { args }) => { desktop = args; return {}; } } } } });
  const viaHttp = loadSend({ url: 'http://f', fetch: async (url, opts) => { browser = [url, JSON.parse(opts.body)]; return { ok: true, json: async () => ({}) }; } });
  const { to, ...invoice } = proofFor('77', 'abc', '');
  await viaTauri(to, 5, 1, 2, invoice);
  await viaHttp(to, 5, 1, 2, { ...invoice, keystones: ['http://k'], short_slot_id: 9 });
  const body = { to: '77', amount_atoms: 5, fee_atoms: 1, shard_id: 2, beacon: false, invoice_id: 'abc' };
  assert.deepEqual(desktop, { ...body, account: null });
  assert.deepEqual(browser, ['http://f/wallet/send', { ...body, keystones: ['http://k'], short_slot_id: 9 }]);
});

test('a link with an amount and no invoice says so, and a refused repeat is sent only after the user confirms', async () => {
  assert.deepEqual(proofFor('77', null, null, 5), { to: '77', from_link: true });
  assert.equal(proofFor('77', null, null, 0), null, 'an address alone asks for no amount');

  const en = JSON.parse(read('src/locales/en.json'));
  const texts = { invoice: en['server.e.paidAlready'], link: en['server.e.linkPaidAlready'] };   // as the service words them
  for (const [kind, error] of Object.entries(texts)) {
    const sent = [];
    const reply = args => { sent.push(args); return args.pay_again ? { txid: 'aa' } : null; };
    const viaTauri = loadSend({ IS_TAURI: true, window: { __TAURI__: { core: { invoke: async (_, { args }) => { const r = reply(args); if (!r) throw error; return r; } } } } });
    const viaHttp = loadSend({ url: 'http://f', fetch: async (_, o) => { const r = reply(JSON.parse(o.body)); return { ok: !!r, status: 409, json: async () => r || { error } }; } });
    for (const send of [viaTauri, viaHttp]) {
      sent.length = 0;
      const refused = await send('77', 5, 1, 2, { from_link: true, pay_again: false });
      assert.equal(refused.repeat, kind);
      assert.equal((await send('77', 5, 1, 2, { from_link: true, pay_again: true })).txid, 'aa');
      assert.deepEqual(sent.map(a => [a.from_link, a.pay_again]), [[true, undefined], [true, true]]);
    }
  }
  const wallet = read('src/view-wallet.jsx');
  assert.match(wallet, /if \(res\?\.repeat && !payAgain\) \{ setRepeat\(res\.repeat\); setBusy\(false\); return; \}/);
  assert.equal(wallet.match(/submit\(true\)/g).length, 1, 'only the dialog pays again');
  assert.match(wallet, /onConfirmed=\{\(\) => \{ setRepeat\(null\); submit\(true\); \}\}/);
  desktopDeclares(['from_link', 'pay_again']);
});
