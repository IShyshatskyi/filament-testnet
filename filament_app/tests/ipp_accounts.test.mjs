// FIL-ACCOUNTS-1 for escrow and IPP: calls carry the selected account over HTTP; the desktop app acts on main and says so (R-48).
// Run: node --test filament_app/tests/ipp_accounts.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const backend = fs.readFileSync(new URL('../src/backend.jsx', import.meta.url), 'utf8');

function loadAcctEscrowCall({ account, tauri }) {
  const pstart = backend.indexOf('function paymentAccountId()');
  const pend = backend.indexOf('\n', pstart);
  const start = backend.indexOf('async function acctEscrowCall(');
  const end = backend.indexOf('\nwindow.filamentEscrow = {');
  const src = backend.slice(pstart, pend) + '\n' + backend.slice(start, end);
  const calls = [];
  const fn = new Function('selectedAccountId', 'IS_TAURI', 'escrowCall',
    `${src}\nreturn acctEscrowCall;`)(() => account, tauri, async (...a) => { calls.push(a); return { ok: true }; });
  return { fn, calls };
}

test('main account: path unchanged', async () => {
  const { fn, calls } = loadAcctEscrowCall({ account: 'main', tauri: false });
  await fn('/escrow', 'GET', undefined, 'list_escrows');
  assert.equal(calls[0][0], '/escrow');
});

test('extra account over HTTP: ?account= appended', async () => {
  const { fn, calls } = loadAcctEscrowCall({ account: 'acct-1a2b', tauri: false });
  await fn('/ipp/merchant/inbox', 'GET', undefined, 'ipp_merchant_inbox');
  assert.equal(calls[0][0], '/ipp/merchant/inbox?account=acct-1a2b');
});

test('desktop app (R-48): escrow and IPP calls are for main, whatever account is selected, and carry no account id', async () => {
  const { fn, calls } = loadAcctEscrowCall({ account: 'acct-1a2b', tauri: true });
  const r = await fn('/escrow', 'GET', undefined, 'list_escrows');
  assert.equal(r.ok, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], '/escrow');
});

test('desktop app (R-48): the views that make those calls say main and hide the switcher', () => {
  const app = fs.readFileSync(new URL('../src/app.jsx', import.meta.url), 'utf8');
  assert.match(app, /mainOnly=\{IS_TAURI && \(view === 'providers' \|\| view === 'scanpay'\)\}/);
  const accounts = fs.readFileSync(new URL('../src/view-accounts.jsx', import.meta.url), 'utf8');
  assert.match(accounts, /if \(mainOnly\)[\s\S]*tr\('acct\.mainAccount'\)/);
  // The payment data hooks follow the payment account, never the raw selection.
  const prov = fs.readFileSync(new URL('../src/view-providers.jsx', import.meta.url), 'utf8');
  const ipp = fs.readFileSync(new URL('../src/ipp-shared.jsx', import.meta.url), 'utf8');
  assert.doesNotMatch(prov, /const account = useSelectedAccount\(\)/);
  assert.match(ipp, /const account = usePaymentAccount\(\)/);
  assert.match(ipp, /mainOnlyNote/);
});

test('every escrow and IPP call goes through the account-aware wrapper', () => {
  const i = backend.indexOf('window.filamentEscrow = {');
  const j = backend.indexOf('// SAM client policy (POL-5)');
  const block = backend.slice(i, j);
  assert.doesNotMatch(block, /[^t]escrowCall\(/);
});
