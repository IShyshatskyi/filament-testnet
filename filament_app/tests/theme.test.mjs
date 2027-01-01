// Night is the default, the choice is kept, and day mode defines every colour that night mode does.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const read = f => readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');

function load(store) {
  const ctx = {
    document: { documentElement: { dataset: {} } },
    localStorage: { getItem: k => store[k] ?? null, setItem: (k, v) => { store[k] = v; } },
  };
  vm.runInNewContext(read('theme.js'), ctx);
  return ctx;
}

test('night is the default and the choice is kept', () => {
  const store = {};
  const app = load(store);
  assert.equal(app.document.documentElement.dataset.theme, 'dark');
  app.setTheme('light');
  assert.equal(app.document.documentElement.dataset.theme, 'light');
  assert.equal(load(store).currentTheme(), 'light');
  assert.equal(load({ filament_theme: 'other' }).currentTheme(), 'dark');
});

test('the browser extension can open the page in its language and colours; a saved choice wins', () => {
  const open = (file, search, store, ask) => {
    const ctx = { location: { search }, URLSearchParams, document: { documentElement: { dataset: {} } },
      localStorage: { getItem: k => store[k] ?? null, setItem() {} }, I18N_CATALOGS: { en: {} } };
    return vm.runInNewContext(`${read(file)};${ask}`, ctx);
  };
  assert.equal(open('theme.js', '?lang=es&theme=light', {}, 'currentTheme()'), 'light');
  assert.equal(open('theme.js', '?theme=light', { filament_theme: 'dark' }, 'currentTheme()'), 'dark');
  assert.equal(open('i18n.js', '?lang=es', {}, 'currentLocale()'), 'es');
  assert.equal(open('i18n.js', '?lang=es', { filament_lang: 'ar' }, 'currentLocale()'), 'ar');
  assert.equal(open('i18n.js', '?lang=xx', {}, 'currentLocale()'), 'en');
});

const css = read('styles.css');
const block = selector => {
  const start = css.indexOf(`${selector} {`);
  return Object.fromEntries([...css.slice(start, css.indexOf('\n}', start)).matchAll(/(--[\w-]+):\s*([^;]+);/g)].map(m => [m[1], m[2]]));
};
const night = block(':root');
const day = block(':root[data-theme="light"]');

test('day mode sets every colour of night mode', () => {
  const colours = Object.keys(night).filter(k => !/^--(r|font)-/.test(k));
  assert.ok(colours.length > 30);
  assert.deepEqual(colours.filter(k => !(k in day)), []);
});

const luminance = hex => {
  const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a, b) => { const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

test('text is readable in day mode (contrast of at least 4.5)', () => {
  for (const fg of ['--fg-1', '--fg-2', '--fg-3', '--fg-4', '--fg-5', '--accent', '--ok', '--warn', '--fork', '--bad']) {
    for (const bg of ['--bg-1', '--bg-2', '--bg-3', '--bg-4']) {
      assert.ok(contrast(day[fg], day[bg]) >= 4.5, `${fg} on ${bg}: ${contrast(day[fg], day[bg]).toFixed(2)}`);
    }
  }
  assert.ok(contrast(day['--on-accent'], day['--accent']) >= 4.5);
  assert.ok(contrast(day['--on-warn'], day['--warn']) >= 4.5);
});
