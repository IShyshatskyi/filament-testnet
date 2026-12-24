// Translations of the app: nothing missing or outdated, and no English left in the code of translated screens.
// Run: node --test filament_app/tests/i18n.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const { SRC, TRANSLATIONS, loadCatalogs, findProblems, sourceHash, loadI18n } = createRequire(import.meta.url)('../i18n-tools.js');
const catalogs = loadCatalogs();
const { en } = catalogs;
const read = f => fs.readFileSync(path.join(SRC, f), 'utf8');
const sources = fs.readdirSync(SRC).filter(f => /\.jsx?$/.test(f) && f !== 'i18n.js');

// Screens whose text is all in src/locales. Add a file here when its text has been moved.
const TRANSLATED = ['view-setup.jsx', 'view-accounts.jsx', 'view-wallet.jsx', 'view-sent-tx.jsx',
  'view-dashboard.jsx', 'view-contacts.jsx', 'view-messages.jsx', 'view-scan-pay.jsx', 'scan-pay-shared.jsx', 'app.jsx',
  'view-terminal.jsx', 'terminal-lock.jsx', 'nfc-ndef.jsx', 'view-hardware.jsx', 'view-providers.jsx', 'ipp-live.jsx', 'ipp-shared.jsx',
  'view-chains.jsx', 'view-proofs.jsx', 'view-sync.jsx', 'view-network.jsx', 'view-peers.jsx', 'view-alerts.jsx', 'view-logs.jsx',
  'view-settings.jsx', 'peer-trust-ui.jsx', 'view-agent-confirm.jsx', 'view-mcp-accept.jsx', 'atoms.jsx'];
// Names, units and examples that are the same in every language.
const SAME_EVERYWHERE = ['Filament', 'FILAMENT', 'HCRN', 'Beacon Coin', 'Shard Coin', 'Keystone', 'KB', 'MB', 'http://127.0.0.1:7379',
  'https://…', 'https://provider.example/sam', 'https://provider.example', 'https://policy.example/v1', 'http://127.0.0.1:7380', 'http://127.0.0.1:8380',
  '/archive/head', '/archive', 'Mainnet', 'Testnet', 'Devnet'];

test('every text is translated and up to date (node i18n-tools.js lists what is not)', () => {
  assert.deepEqual(findProblems().map(p => `${p.lang} ${p.key}: ${p.problem}`), []);
});

test('missing, changed and damaged translations are reported', () => {
  const small = { en: { a: 'Hi {n}', b: '<b>x</b>' }, es: { a: 'Hola', b: '<b>x</b>' }, zh: { a: '{n}' }, ar: { a: '{n}', b: '<b>x</b>', 'c.few': 'x' } };
  const found = findProblems(small, { a: sourceHash('Hi'), b: sourceHash('<b>x</b>') }).map(p => `${p.lang} ${p.key} ${p.problem}`);
  assert.deepEqual(found, ['es a different {placeholders}', 'zh b missing', 'ar c.few not in en.json', 'all a English changed']);
});

test('the code asks only for texts that exist, and every text is used', () => {
  const code = sources.map(read).join('\n');
  const exists = k => k in en || `${k}.other` in en;
  const asked = [...code.matchAll(/\btr(?:n|Rich)?\(\s*'([^']+)'/g)].map(m => m[1]);
  assert.ok(asked.length > 200);
  assert.deepEqual(asked.filter(k => !exists(k)), []);
  // A key is used when it stands in the code whole, or its beginning does: tr(`sent.stage.${stage}`).
  const starts = [...code.matchAll(/`([a-z][\w.]*\.)\$\{/g)].map(m => m[1]).concat('app.title.', 'app.nav.');
  const unused = Object.keys(en).filter(k => !k.startsWith('server.')).filter(k => {
    const base = k.replace(/\.(one|other)$/, '');
    return ![`'${k}'`, `'${base}'`].some(q => code.includes(q)) && !starts.some(s => k.startsWith(s));
  });
  assert.deepEqual(unused, []);
});

test('translated screens have no English text in their code', () => {
  const found = [];
  for (const file of TRANSLATED) {
    read(file).split('\n').forEach((line, i) => {
      const code = line.replace(/\{\/\*.*?\*\/\}/g, '').replace(/(^|\s)\/\/.*$/, '');
      const texts = [
        ...[...code.matchAll(/(?<![=\s])>([^<>{}=;()]*[A-Za-z]{2}[^<>{}=;()]*)(?=[<{])/g)].map(m => m[1]),
        ...[...code.matchAll(/\b(?:title|placeholder|label|aria-label|alt)="([^"]*[A-Za-z]{2}[^"]*)"/g)].map(m => m[1]),
        ...[...code.matchAll(/\btoast\(\s*['"`]([^'"`]+)/g)].map(m => m[1]),
      ];
      // A line of a paragraph that stands on its own.
      if (/^\s*[A-Z][a-z]+( [\w,.'—-]+){2,}\s*$/.test(code)) texts.push(code);
      for (const t of texts.map(x => x.trim())) {
        const left = SAME_EVERYWHERE.reduce((s, n) => s.replaceAll(n, ''), t);
        if (/[A-Za-z]{2}/.test(left)) found.push(`${file}:${i + 1}: ${t}`);
      }
    });
    // Whole sentences between two tags, also over several lines and with ; or brackets in them.
    const whole = read(file).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '');
    for (const [, t] of whole.matchAll(/[\w"'}\/]>\s*([A-Z][a-z]*(?:\s+[\w,.;:()'’&-]+){3,})\s*(?=[<{])/g)) found.push(`${file}: ${t}`);
  }
  assert.deepEqual(found, [], 'move these texts to src/locales/en.json and show them with tr()');
});

test('sides are written as start / end, so that Arabic mirrors', () => {
  const css = read('styles.css').replace(/\/\*[\s\S]*?\*\//g, '');
  assert.deepEqual(css.match(/(?:[;{\s](?:left|right)|(?:margin|padding|border)-(?:left|right)[\w-]*)\s*:[^;}]*|text-align:\s*(?:left|right)/g), null);
});

test('values, plurals, tags and service messages', () => {
  const [EN, ES, AR] = ['en', 'es', 'ar'].map(loadI18n);
  assert.equal(EN.trn('app.peers', 1), '1 peer');
  assert.equal(EN.trn('app.peers', 0), '0 peers');
  assert.equal(ES.tr('common.shard', { n: 3 }), 'Shard 3');
  assert.equal(AR.tr('common.shard', { n: 3 }), 'الشظية \u20683\u2069');
  assert.match(AR.trn('app.peers', 3), /أقران/);
  assert.equal(EN.tr('no.such.key'), 'no.such.key');
  // A value cannot add a tag.
  const rich = EN.trRich('setup.done.lede', { network: '<b>x</b>' });
  assert.equal(rich[1].children[0].children[0], '<b>x</b>');
  assert.equal(ES.trServer('wrong password'), 'contraseña incorrecta');
  assert.equal(ES.trServer("the label 'Ana' is already used"), 'el nombre «Ana» ya está en uso');
  assert.equal(ES.trServer('something new'), 'something new');
  for (const lang of TRANSLATIONS) assert.ok(loadI18n(lang).tr('send.title', { unit: 'Shard Coin' }).includes('Shard Coin'));
});

test('service messages: shards count from 1, and a message inside a message is translated too', () => {
  const [EN, ES] = ['en', 'es'].map(loadI18n);
  assert.equal(EN.trServer('shard 0 height 7 output 1 (not_open)'), 'shard 1 height 7 output 1 (not_open)');
  assert.match(EN.trServer('Legs on shards [0, 2] were accepted; the rest were not. Do not send again: that would pay those legs twice. '
    + 'Cancel the invoice or ask the merchant.'), /^Legs on shards 1, 3 were accepted/);
  assert.match(ES.trServer('no Keystone accepted the transaction (http://127.0.0.1:1: no answer)'), /sin respuesta\)$/);
  assert.equal(ES.trServer('no signing key configured — start Filament with --signing-key-file').startsWith('no hay clave'), true);
  assert.equal(EN.trServer('wrong password'), 'wrong password');
  // Each message is found under its own text, not under a more general one.
  for (const lang of TRANSLATIONS) {
    const L = loadI18n(lang);
    const wrong = Object.keys(en).filter(k => k.startsWith('server.')).filter(k => {
      const vars = Object.fromEntries([...en[k].matchAll(/\{(\w+)\}/g)].map(([, n]) => [n, 'xy']));
      return L.trServer(en[k].replace(/\{\w+\}/g, 'xy')) !== L.tr(k, vars);
    });
    assert.deepEqual(wrong, [], lang);
  }
});

// Some messages come from the desktop app, so this runs only where its code (src-tauri/) is present.
// When this fails, the wording in the service has changed: change the `server.*` text and its translations with it.
test('every service message is still worded like this in the code', { skip: !fs.existsSync(path.join(SRC, '../src-tauri/src')) }, () => {
  const files = [];
  const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).forEach(e => {
    const f = path.join(dir, e.name);
    if (e.isDirectory()) { if (!['target', 'locales', 'gen'].includes(e.name)) walk(f); } else if (/\.(rs|jsx?)$/.test(e.name)) files.push(f);
  });
  [path.join(SRC, '../../crates/filament/src'), path.join(SRC, '../src-tauri/src'), SRC].forEach(walk);
  const plain = t => t.replace(/\$?\{[^{}\s"']*\}/g, '{}'); // {name}, ${name}, {n:04X}
  const code = plain(files.map(f => fs.readFileSync(f, 'utf8')).join('\n').replace(/\\\n\s*/g, '').replace(/\\(["'])/g, '$1'));
  // Sentences that the service puts together from two parts.
  const JOINED = { 'server.e.beaconNotSynced': ['the beacon chain', '{} not synced yet — a send needs its verified tip'],
    'server.e.shardNotSynced': ['"shard {}"', '{} not synced yet — a send needs its verified tip'] };
  const gone = Object.keys(en).filter(k => k.startsWith('server.') && !(JOINED[k] || [plain(en[k])]).every(t => code.includes(t)));
  assert.deepEqual(gone, []);
});
