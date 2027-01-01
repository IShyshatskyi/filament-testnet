// Receive names the selected account and does not show the previous account's address.
// Run: node --test filament_app/tests/receive_account.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const wallet = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/view-wallet.jsx'), 'utf8');
const receive = wallet.slice(wallet.indexOf('function WalletReceive('), wallet.indexOf('// ── Send'));

test('Receive names the account beside the address', () => {
  assert.match(receive, /wallet\.receive\.address/);
  assert.match(receive, /acctLabel\(account\)/);
});

test('an address loaded for another account is not shown', () => {
  assert.match(receive, /state\.account === selected/);
  assert.match(receive, /state\.address/);
});
