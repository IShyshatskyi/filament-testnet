// Send form and account list decisions. Run: node --test filament_app/tests/send_form_logic.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const sandbox = {};
vm.runInNewContext(fs.readFileSync(new URL('../src/send-form-logic.js', import.meta.url), 'utf8'), sandbox);
const { alertsForAccount, visibleAccounts, usableAccountId, coinsByChain, autoShard, sendBlockReason, needsUnlock, asksPayeePassword, confirmUnknownPayee, fundsInFlight, paymentHistory, contactName, payeeOf, coinsByUnit, txChainSync, syncProblem, feeBelowEstimate, nodeRefusal } = sandbox;
const plain = v => JSON.parse(JSON.stringify(v));

const empty = { id: 'main', address: '0'.repeat(64), watch_only: true, unlocked: false };
const login = { id: 'main', address: 'ab'.repeat(32), watch_only: true, unlocked: false };
const added = { id: 'acct-1', address: 'cd'.repeat(32), watch_only: false, unlocked: true };

test('an empty start-up account is not shown; one with an address is, also when watch only', () => {
  assert.deepEqual(plain(visibleAccounts([empty, added])), [added]);
  assert.deepEqual(plain(visibleAccounts([login, added])), [login, added]);
  assert.deepEqual(plain(visibleAccounts(null)), []);
});

test('the first added account becomes active when the start-up one is empty', () => {
  assert.equal(usableAccountId([empty, added], 'main'), 'acct-1');
  assert.equal(usableAccountId([login, added], 'main'), 'main');
  assert.equal(usableAccountId([login, added], 'acct-1'), 'acct-1');
  assert.equal(usableAccountId([login, added], 'gone'), 'main');
  assert.equal(usableAccountId([empty], 'main'), 'main');
});

test('alerts are filtered by account; those of the service itself always stay', () => {
  const list = [{ id: 1, account: 'aa' }, { id: 2 }, { id: 3, account: 'bb' }];
  const ids = who => plain(alertsForAccount(list, who)).map(a => a.id);
  assert.deepEqual(ids('all'), [1, 2, 3]);
  assert.deepEqual(ids('aa'), [1, 2]);
  assert.deepEqual(plain(alertsForAccount(null, 'aa')), []);
});

const utxos = [
  { value: 0.7, shard_id: 3 }, { value: 0.1, shard_id: 3 }, { value: 0.2, shard_id: 0 }, { value: 5, shard_id: 0, beacon: true }, { value: 2, shard_id: 9 },
];

test('coins are summed per chain in atoms, beacon first', () => {
  assert.deepEqual(plain(coinsByChain(utxos)).map(c => [c.key, c.coins, c.count]), [['beacon', 5, 1], ['0', 0.2, 1], ['3', 0.8, 2], ['9', 2, 1]]);
});

test('automatic picks the smallest followed shard that covers the payment, never the beacon chain', () => {
  const c = coinsByChain(utxos);
  assert.equal(autoShard(c, 0.15, [0, 3, 9]), 0);
  assert.equal(autoShard(c, 0.8, [0, 3, 9]), 3);
  assert.equal(autoShard(c, 0.8, [0, 9]), 9);
  assert.equal(autoShard(c, 2.5, [0, 3, 9]), null);
});

test('the reason names what is missing', () => {
  const ok = { to: 'a'.repeat(64), amount: 0.5, fee: 0.00001008, available: 1, balanceKnown: true, slotOk: true, account: added, hasKey: false };
  const why = o => sendBlockReason({ ...ok, ...o });
  assert.equal(why({}), null);
  assert.equal(why({ amount: 1 }), 'send.why.fee');
  assert.equal(why({ amount: 0.99998992 }), null, 'all but the fee');
  assert.equal(why({ amount: 2 }), 'send.why.funds');
  assert.equal(why({ amount: 2, auto: true, allShards: 3 }), 'send.why.oneShard');
  assert.equal(why({ amount: 0 }), 'send.why.amount');
  assert.equal(why({ to: 'ab' }), 'send.why.to');
  assert.equal(why({ slotOk: false }), 'send.slotBad');
  assert.equal(why({ balanceKnown: false }), 'send.why.balance');
  assert.equal(why({ account: { ...added, unlocked: false } }), 'send.why.locked');
  assert.equal(why({ account: login }), 'send.why.key');
  assert.equal(why({ account: login, hasKey: true }), null);
  assert.equal(why({ account: login, hasKey: true, signWith: 'hardware' }), 'send.why.hardware');
});

test('an unlock button is offered for a locked account only', () => {
  assert.equal(needsUnlock({ ...added, unlocked: false }), true);
  assert.equal(needsUnlock(added), false);
  assert.equal(needsUnlock(login), false, 'a watch-only account has nothing to unlock');
  assert.equal(needsUnlock(null), false);
});

const coin = (height, value, o = {}) => ({ height, output_idx: 1, value, shard_id: 0, beacon: false, ...o });
const payment = (stage, spends, o = {}) => ({ stage, shard_id: 0, beacon: false, amount_atoms: 70_000_000, fee_atoms: 1_008, change_atoms: 29_998_992,
  spent_outpoints: spends.map(height => ({ height, output_idx: 1 })), ...o });

test('a coin used by an unfinished payment is not spendable; the amount sent and the change are shown apart', () => {
  const f = fundsInFlight([payment('pending', [430])], [coin(430, 1), coin(500, 0.5)]);
  assert.deepEqual(plain(f.shard), { held: 1, sending: 0.70001008, change: 0.29998992, stuck: 0, maturing: 0 });
  assert.deepEqual(plain(f.beacon), { held: 0, sending: 0, change: 0, stuck: 0, maturing: 0 });
  assert.deepEqual(plain(f.free).map(u => u.height), [500]);
});

test('a stuck payment is counted as stuck, not as being sent', () => {
  for (const stage of ['stuck', 'dropped']) {
    assert.deepEqual(plain(fundsInFlight([payment(stage, [430])], [coin(430, 1)]).shard), { held: 1, sending: 0, change: 0.29998992, stuck: 0.70001008, maturing: 0 });
  }
});

test('a payment in a block counts until the balance has caught up with it, then no more', () => {
  const sent = [payment('included', [430])];
  assert.equal(fundsInFlight(sent, [coin(430, 1)]).shard.sending, 0.70001008);
  assert.deepEqual(plain(fundsInFlight(sent, [coin(893, 0.29998992)]).shard), { held: 0, sending: 0, change: 0, stuck: 0, maturing: 0 });
});

test('replaced and conflicted payments hold nothing; the same height on another chain is another coin', () => {
  const none = { held: 0, sending: 0, change: 0, stuck: 0, maturing: 0 };
  assert.deepEqual(plain(fundsInFlight([payment('replaced', [430]), payment('conflicted', [430])], [coin(430, 1)]).shard), none);
  assert.deepEqual(plain(fundsInFlight([payment('pending', [430], { shard_id: 5 })], [coin(430, 1)]).shard), none);
  const b = fundsInFlight([payment('pending', [430], { beacon: true })], [coin(430, 1), coin(430, 2, { beacon: true })]);
  assert.deepEqual([b.shard.held, b.beacon.held], [0, 2]);
  assert.equal(fundsInFlight(null, null).free.length, 0);
});

test('Send says when the coins are in an unfinished payment', () => {
  const o = { to: 'a'.repeat(64), amount: 0.5, fee: 0.00001008, available: 0, held: 1, balanceKnown: true, slotOk: true, account: added, hasKey: false };
  assert.equal(sendBlockReason(o), 'send.why.inFlight');
  assert.equal(sendBlockReason({ ...o, amount: 5 }), 'send.why.funds');
});

const row = (type, value, height, created, idx, o = {}) => ({ id: `${type}${created}:${idx}`, txid: '', type, value, height, confirmations: 9, fee: 0,
  shard_id: 0, beacon: false, output_created_height: created, output_idx: idx, ...o });
const rehearsal = [row('receive', 0.29998992, 893, 893, 2), row('send', -1, 893, 430, 1), row('receive', 1, 430, 430, 1)];

test('a payment is one line with its amount, fee and payee; its change is not listed as received', () => {
  const lines = plain(paymentHistory(rehearsal, [payment('included', [430], { txid: 'ffb3', to: 'ec65' })]));
  assert.deepEqual(lines.map(t => [t.type, t.value, t.height]), [['send', -0.7, 893], ['receive', 1, 430]]);
  assert.deepEqual([lines[0].fee, lines[0].to, lines[0].txid, !!lines[0].net], [0.00001008, 'ec65', 'ffb3', false]);
});

test('a payment sent from another device shows what left the wallet, fee included', () => {
  const lines = plain(paymentHistory(rehearsal, []));
  assert.deepEqual(lines.map(t => [t.type, t.value, !!t.net]), [['send', -0.70001008, true], ['receive', 1, false]]);
});

test('two coins in one payment are one line; coins received elsewhere stay as they are', () => {
  const h = [row('send', -1, 900, 1, 1), row('send', -2, 900, 2, 1), row('receive', 5, 900, 900, 7, { shard_id: 3 }), row('receive', 0.5, 900, 900, 1), row('receive', 0.4, 900, 900, 2)];
  const tx = payment('included', [1, 2], { amount_atoms: 260_000_000, fee_atoms: 0, change_atoms: 40_000_000, txid: 'aa' });
  assert.deepEqual(plain(paymentHistory(h, [tx])).map(t => [t.type, t.value, t.shard_id]), [['send', -2.6, 0], ['receive', 5, 3], ['receive', 0.5, 0]]);
  assert.deepEqual(plain(paymentHistory(null, null)), []);
});

const BOB = 'ec'.repeat(32), ME = 'e3'.repeat(32), NEW = '77'.repeat(32);
const book = [{ name: 'Bob', address_hex: BOB }];

test('an address is shown by its contact name, in any case; a stranger has none', () => {
  assert.equal(contactName(book, BOB.toUpperCase()), 'Bob');
  assert.equal(contactName(book, NEW), null);
  assert.equal(contactName(null, null), null);
});

test('Send knows contacts and own accounts; any other full address is unknown', () => {
  const accounts = [{ label: 'Savings', address: ME }];
  assert.deepEqual(plain(payeeOf(BOB, book, accounts)), { kind: 'contact', name: 'Bob' });
  assert.deepEqual(plain(payeeOf(ME, book, accounts)), { kind: 'own', name: 'Savings' });
  assert.deepEqual(plain(payeeOf(NEW, book, accounts)), { kind: 'unknown', name: null });
  assert.equal(payeeOf('77', book, accounts), null);
  assert.equal(payeeOf('', null, null), null);
});

test('beacon coins and shard coins are never added together', () => {
  const b = coinsByUnit([coin(1, 0.1), coin(2, 0.2), coin(3, 5, { beacon: true })]);
  assert.deepEqual([b.shard.coins, b.shard.utxos.length, b.beacon.coins, b.beacon.utxos.length], [0.3, 2, 5, 1]);
  assert.deepEqual(plain(coinsByUnit(null)), { beacon: { utxos: [], coins: 0 }, shard: { utxos: [], coins: 0 } });
});

test('Send says that the account has no beacon coins, not that they are on another chain', () => {
  const o = { to: BOB, amount: 0.5, fee: 0.00001, available: 0, balanceKnown: true, slotOk: true, account: added, hasKey: false, beacon: true };
  assert.equal(sendBlockReason(o), 'send.why.noBeacon');
  assert.equal(sendBlockReason({ ...o, available: 0.2 }), 'send.why.funds');
});

test('only an added account with its key here is asked for a password before paying a stranger', () => {
  assert.equal(asksPayeePassword(added), true);
  assert.equal(asksPayeePassword({ ...added, unlocked: false }), true);
  assert.equal(asksPayeePassword(login), false);
  assert.equal(asksPayeePassword({ id: 'watch', watch_only: true, unlocked: false }), false);
  assert.equal(asksPayeePassword(null), false);
});

test('the right password lets the payment through; a wrong one does not', async () => {
  const seen = [];
  const unlock = async (id, password) => {
    seen.push([id, password]);
    if (password !== 'right') throw new Error('wrong password');
  };
  const addContact = async () => { throw new Error('should not save'); };
  const ok = await confirmUnknownPayee({ account: added, password: 'right', name: '', to: NEW, unlock, addContact });
  assert.deepEqual(plain(ok), { send: true, saved: false, saveError: null });
  assert.deepEqual(seen, [['acct-1', 'right']]);
  await assert.rejects(
    confirmUnknownPayee({ account: added, password: 'wrong', name: 'Ada', to: NEW, unlock, addContact }),
    /wrong password/,
  );
  await assert.rejects(
    confirmUnknownPayee({ account: added, password: '', name: '', to: NEW, unlock, addContact }),
    /password required/,
  );
});

test('Main and a watch-only account confirm without a password, and a typed name is saved', async () => {
  const saved = [];
  const unlock = async () => { throw new Error('must not unlock'); };
  const addContact = async (contact) => { saved.push(contact); };
  const main = await confirmUnknownPayee({ account: login, password: '', name: ' Ada ', to: NEW, unlock, addContact });
  assert.equal(main.send, true);
  assert.equal(main.saved, true);
  const watch = await confirmUnknownPayee({
    account: { id: 'watch', watch_only: true }, password: '', name: '', to: NEW, unlock, addContact,
  });
  assert.equal(watch.send, true);
  assert.deepEqual(plain(saved), [{ name: 'Ada', address_hex: NEW }]);
});

test('a contact that cannot be saved does not cancel the payment', async () => {
  const result = await confirmUnknownPayee({
    account: login, password: '', name: 'Ada', to: NEW,
    unlock: async () => {},
    addContact: async () => { throw new Error('disk full'); },
  });
  assert.equal(result.send, true);
  assert.equal(result.saved, false);
  assert.match(result.saveError.message, /disk full/);
});

// CR-79
test('"send all" with an automatic chain always finds the shard that holds the coins', () => {
  let seed = 7;
  const rnd = n => (seed = (seed * 48271) % 2147483647) % n;
  const fee = 1008;
  for (let i = 0; i < 20000; i++) {
    const atoms = fee + 1 + rnd(2_000_000_000);
    const byChain = coinsByChain([{ value: atoms / 1e8, shard_id: 5 }]);
    const amount = (atoms - fee) / 1e8;
    assert.equal(autoShard(byChain, amount + fee / 1e8, [0, 5]), 5, `${atoms} atoms`);
    assert.equal(autoShard(byChain, amount + (fee + 1) / 1e8, [0, 5]), null, `${atoms} atoms, one too many`);
    assert.equal(sendBlockReason({ to: 'a'.repeat(64), amount, fee: fee / 1e8, available: byChain[0].coins, balanceKnown: true, slotOk: true, account: added, auto: true, allShards: byChain[0].coins }), null);
  }
});

test('without a shard nothing is sent', () => {
  const page = fs.readFileSync(new URL('../src/view-wallet.jsx', import.meta.url), 'utf8');
  assert.match(page, /const sendShard = isBeacon \? 0 : isAuto \? autoPick :/);
  assert.match(page, /const valid +=.* && sendShard != null;/);
});

// CR-80
test('block rewards that are not mature yet are counted apart and are not free', () => {
  const list = [{ value: 5, height: 9, output_idx: 0, shard_id: 1, coinbase: true, matures_in: 3 }, { value: 1, height: 8, output_idx: 1, shard_id: 1, matures_in: 0 },
    { value: 2, height: 9, output_idx: 0, beacon: true, shard_id: 0, coinbase: true, matures_in: 1 }];
  const f = plain(fundsInFlight([], list));
  assert.deepEqual([f.shard.maturing, f.beacon.maturing, f.shard.held], [5, 2, 0]);
  assert.deepEqual(f.free.map(u => u.value), [1]);
  const why = o => sendBlockReason({ to: 'a'.repeat(64), amount: 3, fee: 0.00001008, available: 1, balanceKnown: true, slotOk: true, account: added, maturing: 5, ...o });
  assert.equal(why({}), 'send.why.maturing');
  assert.equal(why({ amount: 9 }), 'send.why.funds');
  assert.equal(why({ available: 0, beacon: true }), 'send.why.maturing');
});

// CR-78
test('the invoice forms send a number of blocks, not a height', () => {
  for (const f of ['view-wallet.jsx', 'view-terminal.jsx', 'backend.jsx']) {
    const src = fs.readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');
    assert.match(src, /createInvoice\(\{[^}]*expiry_blocks/);
    assert.doesNotMatch(src, /createInvoice\(\{[^}]*expiry_height/);
  }
});

test('a transaction says whether its shard is followed and synced, and offers a button only where it helps', () => {
  const chains = [{ chain_id: 0, phase: 'synced', height: 163 }, { chain_id: 58, phase: 'synced', height: 1203 }];
  const followed = [{ shard_id: 57, status: 'synced', height: 1203 }, { shard_id: 29, status: 'bootstrapping', height: 0 }];
  const of = (tx, f = followed) => plain(txChainSync(tx, chains, f));
  assert.deepEqual(of({ shard_id: 57 }), { state: 'synced', height: 1203, canFollow: false, problem: null });
  assert.deepEqual(of({ shard_id: 29 }), { state: 'bootstrapping', height: 0, canFollow: true, problem: null });
  assert.deepEqual(of({ shard_id: 3 }), { state: 'unfollowed', height: 0, canFollow: true });
  assert.deepEqual(of({ beacon: true, shard_id: 0 }), { state: 'synced', height: 163, canFollow: false }, 'the beacon chain is always followed');
  assert.deepEqual(of({ shard_id: 3 }, null), { state: 'unknown', height: 0, canFollow: false }, 'an older service does not say');
});

test('a shard that cannot sync says why, and no longer once it is synced', () => {
  const problem = { kind: 'refused', node: 'http://k1', detail: 'bad proof' };
  const of = status => plain(txChainSync({ shard_id: 2 }, [], [{ shard_id: 2, status, height: 0, problem }])).problem;
  assert.deepEqual(of('bootstrapping'), { key: 'wallet.sync.refused', vars: { node: 'http://k1' }, detail: 'bad proof' });
  assert.equal(of('synced'), null);
  assert.equal(syncProblem({ kind: 'something new' }), null);
  assert.equal(syncProblem(undefined), null);
});

test('a fee below the estimate is flagged, in whole atoms', () => {
  assert.equal(feeBelowEstimate('0.00000108', '0.00001008'), true);
  assert.equal(feeBelowEstimate('0.00001008', '0.00001008'), false);
  assert.equal(feeBelowEstimate('0.0001', '0.00001008'), false);
  assert.equal(feeBelowEstimate('0', '0.00001008'), true);
  assert.equal(feeBelowEstimate('', '0.00001008'), false);
  assert.equal(feeBelowEstimate('0', null), false, 'no estimate, no warning');
});

// The nodes' own words, as they reached a user on January 1, 2027.
test('known refusals of a node become numbers for a plain text; anything else stays as it is', () => {
  const wrap = x => `no Keystone accepted the transaction (http://k1:18180: mempool validation failed: ${x})`;
  assert.deepEqual(plain(nodeRefusal(wrap('TransactionBelowMinFee { tx_size_bytes: 200, fee: 108, min_required: 800 }'))), { kind: 'fee', vars: { fee: 108, min: 800 } });
  assert.deepEqual(plain(nodeRefusal(wrap('CoinbaseImmature { prev_height: 1180, prev_output_idx: 0, current_height: 1200, maturity_height: 1244 }'))), { kind: 'immature', vars: { n: 44 } });
  assert.deepEqual(plain(nodeRefusal(wrap('TransactionNotYetValid { locktime: 1657, block_height: 1633 }'))), { kind: 'early', vars: { from: 1657, at: 1633 } });
  assert.equal(nodeRefusal(wrap('CoinbaseImmature')), null);
  assert.equal(nodeRefusal('timeout'), null);
  assert.equal(nodeRefusal(undefined), null);
});
