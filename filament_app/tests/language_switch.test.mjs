// The language switch is on the top bar of every page, and each language names itself.
// Run: node --test filament_app/tests/language_switch.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

test('the app shell puts the language switch on the top bar', () => {
  const app = read('src/app.jsx');
  assert.match(app, /function Topbar[\s\S]*<LanguageSelect id="topbar-language" \/>/);
  assert.match(app, /<Topbar view=\{view\}/);
  assert.match(app, /<div className="content">\{renderView\(\)\}<\/div>/);
});

test('setup and settings also offer the switch', () => {
  assert.match(read('src/view-setup.jsx'), /<LanguageSelect \/>/);
  assert.match(read('src/view-settings.jsx'), /<LanguageSelect id="set-language" \/>/);
});

test('the switch lists English, Spanish, Chinese and Arabic, and each catalog names the control', () => {
  const i18n = read('src/i18n.js');
  for (const id of ['en', 'es', 'zh', 'ar']) assert.match(i18n, new RegExp(`id: '${id}'`));
  for (const lang of ['en', 'es', 'zh', 'ar']) {
    const catalog = JSON.parse(read(`src/locales/${lang}.json`));
    assert.ok(catalog['common.language'] && catalog['common.language'].trim(), lang);
  }
});
