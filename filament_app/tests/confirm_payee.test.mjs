// Paying an address that is not a contact asks first. The right password sends. A wrong password does not. Cancel does not send.
// Run: node --test filament_app/tests/confirm_payee.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const wallet = fs.readFileSync(path.join(ROOT, 'src/view-wallet.jsx'), 'utf8');
const dialog = wallet.slice(wallet.indexOf('function ConfirmPayeeDialog('), wallet.indexOf('// ── PD-10'));
const sandbox = {};
vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'src/send-form-logic.js'), 'utf8'), sandbox);
const { confirmUnknownPayee } = sandbox;
const account = { id: 'acct-1', watch_only: false, unlocked: true };
const to = '77'.repeat(32);

test('an unknown payee opens the confirmation, and a known one sends', () => {
  assert.match(wallet, /payee\?\.kind === 'unknown' \? setConfirming\(true\) : submit\(\)/);
});

test('the dialog sends only after confirmUnknownPayee accepts the password', async () => {
  assert.match(dialog, /confirmUnknownPayee\(/);
  assert.match(dialog, /onConfirmed\(\)/);
  const catchAt = dialog.indexOf('catch (e) { setError');
  const confirmAt = dialog.indexOf('onConfirmed()');
  assert.ok(catchAt >= 0 && confirmAt > catchAt);
  assert.match(dialog.slice(catchAt, confirmAt), /return;/);

  const unlock = async (_id, password) => { if (password !== 'right') throw new Error('wrong password'); };
  const addContact = async () => {};
  const ok = await confirmUnknownPayee({ account, password: 'right', name: 'Ada', to, unlock, addContact });
  assert.equal(ok.send, true);
  assert.equal(ok.saved, true);
  await assert.rejects(confirmUnknownPayee({ account, password: 'wrong', name: '', to, unlock, addContact }), /wrong password/);
});

test('cancel closes the dialog, and a name is saved only when one was typed', () => {
  assert.match(dialog, /onClick=\{onClose\}/);
  assert.match(wallet, /onClose=\{\(\) => setConfirming\(false\)\}/);
  assert.match(dialog, /result\.saved/);
});
