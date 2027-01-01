// send-form-logic.js — decisions of the Send form and the account list, without React (tested with node).

/** An address nobody holds the key of: a wallet started without a key file or --address has 64 zeros. */
function isEmptyAddress(address) {
  return !address || /^0+$/.test(address);
}

/** The accounts to show: the start-up account is left out while it has no address. */
function visibleAccounts(items) {
  return (items || []).filter(a => a.id !== 'main' || !isEmptyAddress(a.address));
}

/** The account to use: the chosen one if it can be shown, else the first shown one, else 'main'. */
function usableAccountId(items, selected) {
  const shown = visibleAccounts(items);
  if (shown.some(a => a.id === selected)) return selected;
  return shown.length ? shown[0].id : 'main';
}

/** Alerts for one account ('all', or an address). Alerts about the whole service belong to every account. */
function alertsForAccount(alerts, address) {
  return (alerts || []).filter(a => address === 'all' || !a.account || a.account === address);
}

/**
 * Coins that an unfinished payment uses. The indexer lists them as unspent until it has seen the payment's block, so the
 * balance alone looks as if nothing was sent. Per unit: { held, sending (amount and fee), change (coming back), stuck }.
 * `maturing` are block rewards that nodes do not let anyone spend yet (`matures_in` blocks to go).
 * `free` are the coins no payment uses and that can be spent now.
 */
function fundsInFlight(sent, utxos) {
  const keyOf = (c, height, idx) => `${c.beacon ? 'beacon' : c.shard_id || 0}:${height}:${idx}`;
  const coins = new Map((utxos || []).map(u => [keyOf(u, u.height, u.output_idx), u]));
  const zero = () => ({ held: 0, sending: 0, change: 0, stuck: 0, maturing: 0 });
  const sums = { shard: zero(), beacon: zero() };
  const used = new Set();
  for (const tx of sent || []) {
    if (tx.stage === 'replaced' || tx.stage === 'conflicted') continue;
    const mine = (tx.spent_outpoints || []).map(o => keyOf(tx, o.height, o.output_idx)).filter(k => coins.has(k) && !used.has(k));
    if (!mine.length) continue;   // the balance already shows this payment
    const t = tx.beacon ? sums.beacon : sums.shard;
    for (const k of mine) { used.add(k); t.held += Math.round(coins.get(k).value * 1e8); }
    t[tx.stage === 'stuck' || tx.stage === 'dropped' ? 'stuck' : 'sending'] += (tx.amount_atoms || 0) + (tx.fee_atoms || 0);
    t.change += tx.change_atoms || 0;
  }
  for (const [k, u] of coins) {
    if (used.has(k) || !(u.matures_in > 0)) continue;
    used.add(k);
    (u.beacon ? sums.beacon : sums.shard).maturing += Math.round(u.value * 1e8);
  }
  const inCoins = t => Object.fromEntries(Object.entries(t).map(([k, atoms]) => [k, atoms / 1e8]));
  return { shard: inCoins(sums.shard), beacon: inCoins(sums.beacon), free: [...coins].filter(([k]) => !used.has(k)).map(([, u]) => u) };
}

/**
 * The history lists coins: a payment appears there as whole coins spent and its change received. This makes one line per
 * payment. A payment this wallet has a record of shows the amount, fee and payee; one sent from elsewhere shows what left
 * the wallet in that block (`net`). Coins received stay as they are.
 */
function paymentHistory(history, sent) {
  const chainOf = c => (c.beacon ? 'beacon' : c.shard_id || 0);
  const atoms = v => Math.round(Math.abs(v) * 1e8);
  const rows = history || [];
  const spends = new Map(rows.filter(r => r.type === 'send' && r.height != null)
    .map(r => [`${chainOf(r)}:${r.output_created_height}:${r.output_idx}`, r]));
  const hidden = new Set();
  const lineAt = new Map();   // the row a payment takes the place of -> its line
  for (const tx of sent || []) {
    if (tx.stage === 'replaced' || tx.stage === 'conflicted' || tx.amount_atoms == null) continue;
    const mine = (tx.spent_outpoints || []).map(o => spends.get(`${chainOf(tx)}:${o.height}:${o.output_idx}`)).filter(r => r && !hidden.has(r));
    if (!mine.length) continue;
    mine.forEach(r => hidden.add(r));
    const change = rows.find(r => r.type === 'receive' && !hidden.has(r) && tx.change_atoms > 0 && r.height === mine[0].height
      && chainOf(r) === chainOf(tx) && atoms(r.value) === tx.change_atoms);
    if (change) hidden.add(change);
    lineAt.set(mine[0], { ...mine[0], value: -tx.amount_atoms / 1e8, fee: (tx.fee_atoms || 0) / 1e8, to: tx.to || '', txid: tx.txid || '',
      output_created_height: null, output_idx: null });
  }
  for (const first of spends.values()) {
    if (hidden.has(first)) continue;
    const same = rows.filter(r => !hidden.has(r) && r.height === first.height && chainOf(r) === chainOf(first));
    same.forEach(r => hidden.add(r));
    const left = same.reduce((sum, r) => sum + (r.type === 'send' ? -atoms(r.value) : atoms(r.value)), 0);
    lineAt.set(first, { ...first, type: left > 0 ? 'receive' : 'send', value: left / 1e8, net: true });
  }
  return rows.flatMap(r => (lineAt.has(r) ? [lineAt.get(r)] : hidden.has(r) ? [] : [r]));
}

/**
 * How far the chain of a transaction is synced, from the live sync status (`chains`, where a shard's chain_id is its id + 1)
 * and the followed shards (null: the service does not say). `canFollow`: a button can follow it or start a sync.
 */
function txChainSync(tx, chains, followed) {
  const row = (chains || []).find(c => c.chain_id === (tx.beacon ? 0 : (tx.shard_id || 0) + 1));
  if (tx.beacon) return { state: row?.phase || 'unknown', height: row?.height || 0, canFollow: false };
  if (!followed) return { state: row?.phase || 'unknown', height: row?.height || 0, canFollow: false };
  const mine = followed.find(f => f.shard_id === (tx.shard_id || 0));
  if (!mine) return { state: 'unfollowed', height: 0, canFollow: true };
  return { state: mine.status, height: mine.height, canFollow: mine.status !== 'synced', problem: mine.status === 'synced' ? null : syncProblem(mine.problem) };
}

/** Why a shard does not sync: a text key and its values from the service's `problem`, or null. */
function syncProblem(problem) {
  const key = { refused: 'wallet.sync.refused', unreachable: 'wallet.sync.unreachable', too_few: 'wallet.sync.tooFew' }[problem?.kind];
  return key ? { key, vars: { node: problem.node || '' }, detail: problem.detail || '' } : null;
}

/** True when a typed fee (in coins) is below the node's estimate, compared in whole atoms. */
function feeBelowEstimate(fee, estimate) {
  const atoms = v => Math.round(parseFloat(v) * 1e8);
  return estimate != null && Number.isFinite(atoms(fee)) && atoms(fee) < atoms(estimate);
}

/** A node's refusal that has a plain explanation: the key part under `send.refused.` and its numbers. Else null. */
function nodeRefusal(text) {
  const s = String(text ?? '');
  const num = (name, n) => Number(new RegExp(`${name} \\{[^}]*\\b${n}: (\\d+)`).exec(s)?.[1] ?? NaN);
  const all = (kind, name, fields) => {
    const vars = Object.fromEntries(Object.entries(fields).map(([k, f]) => [k, num(name, f)]));
    return Object.values(vars).every(Number.isFinite) ? { kind, vars } : null;
  };
  const fee = all('fee', 'TransactionBelowMinFee', { fee: 'fee', min: 'min_required' });
  if (fee) return fee;
  const young = all('immature', 'CoinbaseImmature', { at: 'current_height', ready: 'maturity_height' });
  if (young) return { kind: 'immature', vars: { n: Math.max(1, young.vars.ready - young.vars.at) } };
  return all('early', 'TransactionNotYetValid', { from: 'locktime', at: 'block_height' });
}

/** The name saved for an address, or null. */
function contactName(contacts, address) {
  const hex = String(address || '').toLowerCase();
  return (hex && (contacts || []).find(c => String(c.address_hex).toLowerCase() === hex)?.name) || null;
}

/** Who a full address belongs to: a contact, one of this wallet's accounts, or unknown. Null while it is not complete. */
function payeeOf(to, contacts, accounts) {
  const hex = String(to || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) return null;
  const name = contactName(contacts, hex);
  if (name) return { kind: 'contact', name };
  const own = (accounts || []).find(a => String(a.address).toLowerCase() === hex);
  return own ? { kind: 'own', name: own.label } : { kind: 'unknown', name: null };
}

/** Beacon coins and shard coins are two units: their outputs and sums are kept apart. */
function coinsByUnit(utxos) {
  const part = beacon => {
    const list = (utxos || []).filter(u => !!u.beacon === beacon);
    return { utxos: list, coins: list.reduce((sum, u) => sum + Math.round(u.value * 1e8), 0) / 1e8 };
  };
  return { beacon: part(true), shard: part(false) };
}

/** Coins per chain: [{ key: 'beacon' | '<shard id>', beacon, shard_id, coins, count }], beacon first, then by shard. */
function coinsByChain(utxos) {
  const by = new Map();
  for (const u of utxos || []) {
    const key = u.beacon ? 'beacon' : String(u.shard_id || 0);
    const row = by.get(key) || { key, beacon: !!u.beacon, shard_id: u.beacon ? null : (u.shard_id || 0), atoms: 0, count: 0 };
    row.atoms += Math.round(u.value * 1e8);
    row.count += 1;
    by.set(key, row);
  }
  return [...by.values()]
    .map(({ atoms, ...r }) => ({ ...r, coins: atoms / 1e8 }))
    .sort((a, b) => (a.beacon ? -1 : a.shard_id) - (b.beacon ? -1 : b.shard_id));
}

/**
 * "Automatic" chain: the shard with the smallest balance that covers `total`, so that larger ones stay whole.
 * Only shards in `followed` count (a send needs their verified tip). null when no single shard covers it.
 * Compared in whole atoms, as in `sendBlockReason`: the decimal sum of amount and fee can come out a hair too high.
 */
function autoShard(byChain, total, followed) {
  const atoms = v => Math.round(v * 1e8);
  const fits = (byChain || []).filter(c => !c.beacon && atoms(c.coins) >= atoms(total) && followed.includes(c.shard_id));
  fits.sort((a, b) => a.coins - b.coins || a.shard_id - b.shard_id);
  return fits.length ? fits[0].shard_id : null;
}

/** An added account whose key is here but locked: the page offers to unlock it (a restart locks every account). */
function needsUnlock(account) {
  return !!account && account.id !== 'main' && !account.watch_only && !account.unlocked;
}

/** Paying a stranger asks for the password of an added account whose key is kept here. Main has no password, and a watch-only account typed its key for this payment. */
function asksPayeePassword(account) {
  return !!account && account.id !== 'main' && !account.watch_only;
}

/**
 * Confirm a payment to an address that is not a contact.
 * The right password unlocks the account and the payment may be sent. A wrong or empty password throws, and nothing is sent.
 * A typed name is saved as a contact. A failed save does not cancel the payment; the error is returned so the page can say so.
 */
async function confirmUnknownPayee({ account, password, name, to, unlock, addContact }) {
  if (asksPayeePassword(account)) {
    if (!password) throw new Error('password required');
    await unlock(account.id, password);
  }
  const label = String(name || '').trim();
  let saveError = null;
  if (label) {
    try { await addContact({ name: label, address_hex: to }); }
    catch (e) { saveError = e; }
  }
  return { send: true, saved: !!label && !saveError, saveError };
}

/** Why the Send button is off (a text key), or null when the payment can be sent. */
function sendBlockReason({ to, amount, fee, available, balanceKnown, slotOk, account, signWith, hasKey, auto, allShards, held = 0, maturing = 0, beacon = false }) {
  const atoms = v => Math.round(v * 1e8);
  const need = atoms(amount) + atoms(fee);
  if (!balanceKnown) return 'send.why.balance';
  if (account && !account.watch_only && !account.unlocked) return 'send.why.locked';
  if (to.length !== 64) return 'send.why.to';
  if (!slotOk) return 'send.slotBad';
  if (!(amount > 0)) return 'send.why.amount';
  if (need > atoms(available)) {
    if (beacon && !(available > 0) && !(held > 0) && !(maturing > 0)) return 'send.why.noBeacon';
    if (auto && need <= atoms(allShards)) return 'send.why.oneShard';
    if (need <= atoms(available + held)) return 'send.why.inFlight';
    if (maturing > 0 && need <= atoms(available + held + maturing)) return 'send.why.maturing';
    return atoms(amount) <= atoms(available) ? 'send.why.fee' : 'send.why.funds';
  }
  if (account?.watch_only && signWith === 'hardware') return 'send.why.hardware';
  if (account?.watch_only && !hasKey) return 'send.why.key';
  return null;
}
