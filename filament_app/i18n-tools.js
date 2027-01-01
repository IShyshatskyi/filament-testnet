#!/usr/bin/env node
// i18n-tools.js: checks the app's translations (src/locales/*.json); also used by build.js and the tests.
//   node i18n-tools.js            list missing and outdated texts per language; exit 1 if there are any
//   node i18n-tools.js --accept   after updating es, zh and ar: record the English they now match
//   … --extension                 the same for the browser extension (filament_extension/src/locales)
'use strict';
const fs = require('fs');
const path = require('path');

const SRC = path.join(__dirname, 'src');
const LOCALES = path.join(SRC, 'locales');
const EXTENSION_LOCALES = path.join(__dirname, '../filament_extension/src/locales');
const hashFile = dir => path.join(dir, 'source-hashes.json');
const TRANSLATIONS = ['es', 'zh', 'ar'];
const readJson = f => JSON.parse(fs.readFileSync(f, 'utf8'));
const loadCatalogs = (dir = LOCALES) => Object.fromEntries(['en', ...TRANSLATIONS].map(l => [l, readJson(path.join(dir, `${l}.json`))]));

// Short fingerprint (FNV-1a) of an English text, the same as in the testnet portal.
function sourceHash(text) {
  let h = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(text)) h = Math.imul(h ^ byte, 0x01000193) >>> 0;
  return h.toString(16).padStart(8, '0');
}

const parts = (s, re) => (s.match(re) || []).sort().join(' ');

// [{ lang, key, problem }]; lang is 'all' for a text whose English changed since it was translated.
function findProblems(catalogs = loadCatalogs(), hashes = readJson(hashFile(LOCALES))) {
  const out = [];
  const { en } = catalogs;
  for (const lang of TRANSLATIONS) {
    for (const [key, source] of Object.entries(en)) {
      const text = catalogs[lang][key];
      if (!text || !text.trim()) { out.push({ lang, key, problem: 'missing' }); continue; }
      if (parts(text, /\{\w+\}/g) !== parts(source, /\{\w+\}/g)) out.push({ lang, key, problem: 'different {placeholders}' });
      if (parts(text, /<\/?\w+>/g) !== parts(source, /<\/?\w+>/g)) out.push({ lang, key, problem: 'different <tags>' });
    }
    for (const key of Object.keys(catalogs[lang])) {
      // A language may have plural forms that English does not (Arabic: key.few).
      const plural = /\.(zero|two|few|many)$/.test(key) && key.replace(/\w+$/, 'other') in en;
      if (!(key in en) && !plural) out.push({ lang, key, problem: 'not in en.json' });
    }
  }
  for (const [key, source] of Object.entries(en)) {
    if (hashes[key] !== sourceHash(source)) out.push({ lang: 'all', key, problem: hashes[key] ? 'English changed' : 'new, not accepted' });
  }
  return out;
}

// The functions of src/i18n.js in one language, for tests that run app code in Node.
function loadI18n(locale = 'en') {
  const src = fs.readFileSync(path.join(SRC, 'i18n.js'), 'utf8');
  const store = { getItem: () => locale, setItem() {} };
  return new Function('I18N_CATALOGS', 'localStorage', 'React',
    `${src}\nreturn { tr, trn, trRich, trServer, i18nDir, currentLocale };`)(
    loadCatalogs(), store, { Fragment: 'fragment', createElement: (type, props, ...children) => ({ type, props, children }) });
}

module.exports = { SRC, EXTENSION_LOCALES, readJson, hashFile, TRANSLATIONS, loadCatalogs, sourceHash, findProblems, loadI18n };

if (require.main === module) {
  const dir = process.argv.includes('--extension') ? EXTENSION_LOCALES : LOCALES;
  const accept = process.argv.includes('--accept');
  const problems = findProblems(loadCatalogs(dir), fs.existsSync(hashFile(dir)) ? readJson(hashFile(dir)) : {})
    .filter(p => !(accept && p.lang === 'all'));
  problems.forEach(p => console.error(`${p.lang}\t${p.key}\t${p.problem}`));
  if (problems.length) { console.error(`${problems.length} to fix in ${path.relative(process.cwd(), dir)}`); process.exit(1); }
  const { en } = loadCatalogs(dir);
  if (accept) fs.writeFileSync(hashFile(dir), JSON.stringify(Object.fromEntries(Object.entries(en).map(([k, v]) => [k, sourceHash(v)])), null, 2) + '\n');
  console.log(`i18n: ${Object.keys(en).length} texts, ${TRANSLATIONS.join(' / ')} complete${accept ? ' (accepted)' : ''}`);
}
