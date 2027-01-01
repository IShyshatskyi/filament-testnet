// src/i18n.js: the app's texts in English, Spanish, Chinese and Arabic. Loaded first.
//
// English (src/locales/en.json) is the source. Add or change text there, then update es / zh / ar and run
// `node i18n-tools.js --accept`; tests/i18n.test.mjs lists every missing or outdated text until then.
// build.js puts the four files into the bundle as I18N_CATALOGS.
//
//   tr('key', { name })          plain text
//   trn('key', n, { ... })       key.one / key.other (a language may add .few, .many …), chosen by n
//   trRich('key', vars, tags)    text with <b>, <c>, <m> or own tags, as React children
//
// They read the current language at call time, so call them while rendering, never in a module constant.

const I18N_LOCALES = [
  { id: 'en', name: 'English', html: 'en',      dir: 'ltr' },
  { id: 'es', name: 'Español', html: 'es',      dir: 'ltr' },
  { id: 'zh', name: '中文',     html: 'zh-Hans', dir: 'ltr' },
  { id: 'ar', name: 'العربية', html: 'ar',      dir: 'rtl' },
];
const I18N_STORE_KEY = 'filament_lang';
const i18nInfo = id => I18N_LOCALES.find(l => l.id === id);

// The saved choice, else the one the browser extension opened the page with (?lang=), else the first system
// language the app has, else English.
function i18nInitialLocale() {
  try {
    const saved = localStorage.getItem(I18N_STORE_KEY);
    if (i18nInfo(saved)) return saved;
  } catch (_) { /* no storage */ }
  const asked = typeof location === 'undefined' ? null : new URLSearchParams(location.search).get('lang');
  if (i18nInfo(asked)) return asked;
  const wanted = typeof navigator === 'undefined' ? [] : (navigator.languages || [navigator.language]);
  for (const tag of wanted) {
    const id = String(tag || '').toLowerCase().split('-')[0];
    if (i18nInfo(id)) return id;
  }
  return 'en';
}

let i18nLocale = i18nInitialLocale();
const i18nListeners = new Set();
function currentLocale() { return i18nLocale; }
function i18nDir() { return i18nInfo(i18nLocale).dir; }

// Called by the main window and by the agent-confirm window.
function i18nApplyToDocument() {
  document.documentElement.lang = i18nInfo(i18nLocale).html;
  document.documentElement.dir = i18nDir();
}

function setLocale(id) {
  if (!i18nInfo(id) || id === i18nLocale) return;
  i18nLocale = id;
  try { localStorage.setItem(I18N_STORE_KEY, id); } catch (_) { /* lasts until the app closes */ }
  i18nApplyToDocument();
  i18nListeners.forEach(fn => fn(id));
}

// Used once, in App: when the language changes, App renders again and every text below it with it.
function useLocale() {
  const [locale, set] = React.useState(i18nLocale);
  React.useEffect(() => { i18nListeners.add(set); return () => { i18nListeners.delete(set); }; }, []);
  return locale;
}

// A missing text falls back to English, then to the key, so a gap never blanks the screen.
function i18nLookup(key) { return I18N_CATALOGS[i18nLocale][key] ?? I18N_CATALOGS.en[key] ?? key; }

// In Arabic text a value such as "0.5 Shard Coin" keeps its own reading order (Unicode FSI … PDI).
function i18nFill(text, vars) {
  return text.replace(/\{(\w+)\}/g, (m, k) => {
    if (!(k in vars)) return m;
    const v = String(vars[k]);
    return v !== '' && i18nDir() === 'rtl' ? `\u2068${v}\u2069` : v;
  });
}

function tr(key, vars = {}) { return i18nFill(i18nLookup(key), vars); }

function trn(key, n, vars = {}) {
  const form = `${key}.${new Intl.PluralRules(i18nInfo(i18nLocale).html).select(n)}`;
  return tr(form in I18N_CATALOGS[i18nLocale] ? form : `${key}.other`, { n, ...vars });
}

const I18N_TAGS = {
  b: c => React.createElement('strong', null, ...c),
  c: c => React.createElement('code', null, ...c),
  m: c => React.createElement('span', { className: 'mono' }, ...c),
};
// Tags come from the text itself and values are filled in afterwards, so a value can never add a tag.
function trRich(key, vars = {}, tags = {}) {
  const render = text => {
    const out = [];
    const re = /<(\w+)>([\s\S]*?)<\/\1>/g;
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) out.push(i18nFill(text.slice(last, m.index), vars));
      const wrap = tags[m[1]] || I18N_TAGS[m[1]];
      out.push(React.createElement(React.Fragment, { key: out.length }, ...(wrap ? [wrap(render(m[2]))] : render(m[2]))));
      last = m.index + m[0].length;
    }
    if (last < text.length) out.push(i18nFill(text.slice(last), vars));
    return out;
  };
  return render(i18nLookup(key));
}

// Messages that reach the app in English from the Filament service, as [key, pattern, value names].
// The text with the most fixed words comes first, so that it wins over a more general one that also fits.
const I18N_SERVER = Object.entries(I18N_CATALOGS.en).filter(([key]) => key.startsWith('server.')).map(([key, source]) => {
  const names = [];
  const pattern = source.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\{(\w+)\}/g, (_, k) => { names.push(k); return '(.+)'; });
  return [key, new RegExp(`^${pattern}$`), names, source.replace(/\{\w+\}/g, '').length];
}).sort((a, b) => b[3] - a[3]);

// Values that need more than being copied: shards are numbered from 0 in the service and from 1 on screen.
const I18N_SERVER_VALUES = {
  shard0: v => (/^\d+$/.test(v) ? Number(v) + 1 : v),
  shards0: v => (v.match(/\d+/g) || []).map(n => Number(n) + 1).join(', ') || v,
  chain0: v => (v === 'beacon' ? tr('common.beacon') : /^shard \d+$/.test(v) ? tr('common.shard', { n: Number(v.slice(6)) + 1 }) : v),
  assurance: v => (`inv.assure.${v}` in I18N_CATALOGS.en ? tr(`inv.assure.${v}`) : v),
  error: v => trServer(v),
};

// A `server.*` text is translated only while the service still says exactly that; anything new or reworded is
// shown as received (tests/i18n.test.mjs compares these texts with the service's code).
function trServer(message) {
  const text = String(message ?? '');
  for (const [key, pattern, names] of I18N_SERVER) {
    const m = text.match(pattern);
    if (m) return tr(key, Object.fromEntries(names.map((k, i) => [k, I18N_SERVER_VALUES[k] ? I18N_SERVER_VALUES[k](m[i + 1]) : m[i + 1]])));
  }
  return text;
}
