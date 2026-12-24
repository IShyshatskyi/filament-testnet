// Contact changes must reach the backend and fail loudly: the Contacts view says "Contact added" unless the call throws.
// Run: node --test filament_app/tests/contact_calls.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/backend.jsx');

function contacts(context) {
  const s = fs.readFileSync(SRC, 'utf8');
  const cut = (from, to) => { const i = s.indexOf(from); return s.slice(i, s.indexOf(to, i)); };
  const code = cut('async function tauriInvoke(', '// ── SSE') + cut('async function escrowCall(', '// Escrow, IPP and merchant')
    + cut('async function acctCall(', 'function makeMockAccounts') + cut('async function listContacts(', '// ── F2F transport');
  const window = { ...context.window };
  vm.runInNewContext(code, { FILAMENT_API_URL: '', AbortController, setTimeout, clearTimeout, console, ...context, window });
  return window.filamentContacts;
}
const FORM = { name: 'a', address_hex: '11'.repeat(32), shard_id: 2, notes: 'n' };
const changes = c => [c.addContact(FORM), c.updateContact({ id: 'x', name: 'b' }), c.deleteContact('x'), c.importContactFromQr('u')];

test('desktop: a refused contact change throws the reason', async () => {
  const invoke = async () => { throw 'invalid address'; };
  const c = contacts({ IS_TAURI: true, window: { __TAURI__: { core: { invoke } } } });
  for (const p of changes(c)) await assert.rejects(p, /invalid address/);
});

test('an edited address is sent, on desktop and in the browser', async () => {
  const seen = [];
  const invoke = async (_cmd, { args }) => { seen.push(args.address_hex); };
  const fetch = async (_url, { body }) => { seen.push(JSON.parse(body).address_hex); return { ok: true, json: async () => ({}) }; };
  const edit = { id: 'x', ...FORM, address_hex: '22'.repeat(32) };
  await contacts({ IS_TAURI: true, window: { __TAURI__: { core: { invoke } } } }).updateContact(edit);
  await contacts({ IS_TAURI: false, FILAMENT_API_URL: 'http://f', fetch }).updateContact(edit);
  assert.deepEqual(seen, [edit.address_hex, edit.address_hex]);
});

test('desktop: a delete, which answers nothing, is not a failure', async () => {
  const c = contacts({ IS_TAURI: true, window: { __TAURI__: { core: { invoke: async () => null } } } });
  await c.deleteContact('x');
});

test('browser: adding a contact sends it, and a refused change throws the reason', async () => {
  const sent = [];
  const answer = { ok: true, status: 200, json: async () => ({ error: 'invalid address' }) };
  const fetch = async (url, opts) => { sent.push([url, opts]); return answer; };
  const c = contacts({ IS_TAURI: false, FILAMENT_API_URL: 'http://f', fetch });
  await c.addContact(FORM);
  const [url, { method, headers, body }] = sent[0];
  assert.deepEqual([url, method, headers['Content-Type'], JSON.parse(body)], ['http://f/contacts', 'POST', 'application/json', FORM]);
  Object.assign(answer, { ok: false, status: 400 });
  for (const p of changes(c)) await assert.rejects(p, /invalid address/);
});
