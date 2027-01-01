// src/theme.js: night (default) or day colours. Loaded right after i18n.js.
//
// The colours are the variables at the top of styles.css; day mode replaces them under :root[data-theme="light"].
// The choice is kept on this device, like the language; the browser extension can open the page with ?theme=light.

const THEME_STORE_KEY = 'filament_theme';

function savedTheme() {
  let theme = null;
  try { theme = localStorage.getItem(THEME_STORE_KEY); } catch (_) { /* no storage */ }
  if (!theme && typeof location !== 'undefined') theme = new URLSearchParams(location.search).get('theme');
  return theme === 'light' ? 'light' : 'dark';
}

let appTheme = savedTheme();
function currentTheme() { return appTheme; }

function applyTheme() {
  if (typeof document !== 'undefined' && document.documentElement) document.documentElement.dataset.theme = appTheme;
}
applyTheme();   // before the first render, in the main window and in the agent-confirm window

function setTheme(theme) {
  appTheme = theme === 'light' ? 'light' : 'dark';
  try { localStorage.setItem(THEME_STORE_KEY, appTheme); } catch (_) { /* lasts until the app closes */ }
  applyTheme();
}
