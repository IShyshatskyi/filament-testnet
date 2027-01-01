// A browser saves a password under the login name that stands before it. Each account password names its account,
// and a coin amount carries the name of its own chain's coin.
// Run: node --test filament_app/tests/account_password_fields.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => fs.readFileSync(path.join(ROOT, 'src', f), 'utf8');
const wallet = read('view-wallet.jsx');
const accounts = read('view-accounts.jsx');
const part = (text, from, to) => text.slice(text.indexOf(from), text.indexOf(to, text.indexOf(from)));

test('the account stands directly before its password when paying a new address', () => {
  const dialog = part(wallet, 'function ConfirmPayeeDialog(', '// ── PD-10');
  const [name, account, password] = ['id="payee-name"', '<AccountOfPassword', 'id="payee-password"'].map((x) => dialog.indexOf(x));
  assert.ok(name > 0 && name < account && account < password);
  assert.match(dialog, /id="payee-name" autoComplete="off"/);
});

test('unlock, backup and a new account name the account too', () => {
  const dialog = part(accounts, 'function PasswordDialog(', 'function RenameDialog(');
  const account = dialog.indexOf('<AccountOfPassword');
  assert.ok(account > 0 && account < dialog.indexOf('id="acct-password"'));
  assert.match(part(accounts, 'function AccountOfPassword(', 'function PasswordDialog('), /autoComplete="username" readOnly value=\{acctLabel\(account\)\}/);
  assert.match(accounts, /id="acct-name" autoComplete="username"/);
});

test('an amount per chain says which coin it is', () => {
  assert.doesNotMatch(wallet, /fmtCoins\(c\.coins, 4\)/);
  assert.match(part(wallet, 'function WalletChainPicker(', '</select>'), /c\.beacon \? 'Beacon Coin' : 'Shard Coin'/);
});
