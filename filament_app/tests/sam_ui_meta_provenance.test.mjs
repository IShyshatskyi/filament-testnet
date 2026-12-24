// Open/cards meta provenance + D16 + discovery/set-meta wiring.
// Run: node --test filament_app/tests/sam_ui_meta_provenance.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const en = JSON.parse(read('src/locales/en.json'));

test('ippLiveBalance maps slot / schemes / terms / endpoint provenance', () => {
  const shared = read('src/ipp-shared.jsx');
  assert.match(shared, /providerSlotId: v\.provider_slot_id/);
  assert.match(shared, /metaHash: v\.meta_hash_hex/);
  assert.match(shared, /termsHash: v\.terms_hash_hex/);
  assert.match(shared, /schemes: Array\.isArray\(v\.provider_schemes\)/);
  assert.match(shared, /endpointSource: v\.endpoint_source/);
  assert.match(shared, /function ippSchemeLabel/);
  assert.match(shared, /function ippFlowLabel/);
  assert.match(shared, /'ipp\.flow\.partner'/);
  assert.match(en['ipp.flow.partner'], /Partner settlement · S3 \(not IPP\)/);
  assert.match(shared, /'ipp\.flow\.s0'/);
  assert.match(en['ipp.flow.s0'], /S0 native escrow/);
  assert.match(shared, /window\.ippFlowLabel = ippFlowLabel/);
});

test('balance cards and open success show provenance + D16 S0', () => {
  const providers = read('src/view-providers.jsx');
  const live = read('src/ipp-live.jsx');
  assert.match(providers, /'ipp\.badge\.s0'/);
  assert.match(en['ipp.badge.s0'], /IPP · S0/);
  assert.match(providers, /ippEndpointSourceLabel\(bal\.endpointSource\)/);
  assert.match(providers, /ippFlowLabel\(bal\.schemes\)/);
  assert.match(live, /'ipp\.lopen\.s0'/);
  assert.match(en['ipp.lopen.s0'], /Filament IPP always opens/);
  assert.match(en['ipp.lopen.s0'], /S0 native escrow/);
  assert.match(live, /ippFlowLabel\(opened\.provider_schemes\)/);
  assert.match(live, /opened\.endpoint_source/);
  assert.match(live, /opened\.terms_hash_hex/);
  assert.match(live, /opened\.meta_hash_hex/);
  assert.match(live, /initialSlot/);
});

test('live Providers tab browses /sam/slots and can prefill open', () => {
  const providers = read('src/view-providers.jsx');
  const backend = read('src/backend.jsx');
  assert.match(backend, /window\.filamentSam/);
  assert.match(backend, /\/sam\/slots/);
  assert.match(backend, /sam_slots_list/);
  assert.match(providers, /filamentSam\.slots/);
  assert.match(providers, /onOpenSlot/);
  assert.match(providers, /'ipp\.sam\.openWith'/);
  assert.match(en['ipp.sam.openWith'], /Open balance with this slot/);
});

test('Settings exposes SetMeta operator card wired to filamentSam.setMeta', () => {
  const settings = read('src/view-settings.jsx');
  const backend = read('src/backend.jsx');
  assert.match(settings, /function SettingsSamSetMeta/);
  assert.match(settings, /<SettingsSamSetMeta toast=\{toast\} \/>/);
  assert.match(settings, /filamentSam\.setMeta/);
  assert.match(backend, /\/sam\/set-meta/);
  assert.match(backend, /sam_set_meta/);
});
