// The extension's "Verify" opens the Proofs screen with the address behind the # (CR-86).
// Run: node --test filament_app/tests/verify_address.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const read = f => fs.readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');

test('only a whole address is taken from the page address', () => {
  const line = read('view-proofs.jsx').match(/^const verifyAddressOf = .*$/m)[0];
  const of = new Function(`${line}\nreturn verifyAddressOf;`)();
  const a = 'ab'.repeat(32);
  assert.equal(of(`#verify=${a}`), a);
  assert.equal(of(`verify=${a}&n=2`), a);
  for (const no of ['', null, '#terminal', '#verify=', `#verify=${a}0`, `#verify=${a.slice(1)}`, `#verify=${a}<b>`, `#x&verify=${a}`]) {
    assert.equal(of(no), null, String(no));
  }
});

test('the Proofs screen starts with it as the recipient', () => {
  assert.match(read('app.jsx'), /<ViewProofs\s+\{\.\.\.p\} key=\{verifyTo\.n\} verifyTo=\{verifyTo\.address\}/);
  assert.match(read('view-proofs.jsx'), /setRecipient\] = React\.useState\(verifyTo \|\| ''\)/);
});
