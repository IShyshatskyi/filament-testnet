#!/usr/bin/env node
// build.js — assembles filament_app/index.html from src/*.jsx + src/styles.css + React
// The JSX is compiled here, so the page needs neither Babel nor the network (scripts/ui/page_build.js).
// Usage: node build.js [--check]
'use strict';

const fs   = require('fs');
const path = require('path');
const { reactScripts, appScript, writeOrCheck } = require('../scripts/ui/page_build.js');

const ROOT = __dirname;
const OUT  = path.join(ROOT, 'index.html');
const CSS  = path.join(ROOT, 'src', 'styles.css');

// JSX load order — forward-reference safe
const FILES = [
  'src/i18n.js',              // tr() and the language choice; the texts are added in front of it
  'src/theme.js',             // night or day colours, set before the first render
  'src/tweaks-panel.jsx',
  'src/test-network.js',      // which networks are test networks (before atoms)
  'src/atoms.jsx',
  'src/peer-trust-ui.jsx',
  'src/mock.jsx',
  'src/merge-live-backend-state.js',
  'src/send-form-logic.js',   // before backend, wallet and accounts
  'src/qr-encode.js',         // before wallet and contacts
  'src/backend.jsx',
  'src/view-dashboard.jsx',
  'src/scan-pay-shared.jsx',
  'src/nfc-ndef.jsx',
  'src/ipp-shared.jsx',       // before wallet/scan/providers — IppWalletSummary / IppScanPayOffer
  'src/sent-tx-logic.js',
  'src/view-sent-tx.jsx',     // sent transactions, stuck-transaction drawer, send nodes
  'src/view-wallet.jsx',
  'src/view-scan-pay.jsx',
  'src/terminal-lock.jsx',
  'src/view-terminal.jsx',
  'src/view-hardware.jsx',
  'src/view-chains.jsx',
  'src/view-proofs.jsx',
  'src/view-sync.jsx',
  'src/view-peers.jsx',
  'src/view-alerts.jsx',
  'src/view-logs.jsx',
  'src/sam-release-request.js', // before Settings — pure Release body helper
  'src/view-settings.jsx',
  'src/view-setup.jsx',
  'src/view-messages.jsx',
  'src/view-contacts.jsx',
  'src/ipp-live.jsx',          // live escrow mode for the Providers view
  'src/view-providers.jsx',
  'src/view-accounts.jsx',      // multiple accounts in one Filament (before app.jsx)
  'src/view-agent-confirm.jsx', // A1 M2 hold-to-confirm (before app.jsx)
  'src/view-mcp-accept.jsx',    // A1 M4 acceptance modal (before app.jsx)
  'src/view-network.jsx',      // L-UI-8 network + run card (before app.jsx)
  'src/app.jsx',
];

const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

function splice(html, tag, replacement) {
  const open  = `<!-- BUILD:${tag} -->`;
  const close = `<!-- /BUILD:${tag} -->`;
  const start = html.indexOf(open);
  const end   = html.indexOf(close);
  if (start === -1 || end === -1) {
    console.error(`build.js: markers <!-- BUILD:${tag} --> / <!-- /BUILD:${tag} --> not found`);
    process.exit(1);
  }
  return html.slice(0, start) + open + '\n' + replacement + '\n' + close + html.slice(end + close.length);
}

const cssContent = read('src/styles.css').trimEnd();
const cssBlock   = `<style>\n${cssContent}\n</style>`;

// The texts (src/locales/*.json) as one constant. `<` is escaped so that no text can end the script element.
const catalogs = require('./i18n-tools.js').loadCatalogs();
const i18nContent = `/* ── src/locales ── */\nconst I18N_CATALOGS = ${JSON.stringify(catalogs, null, 1).replace(/</g, '\\u003c')};\n\n`;

const jsxContent = i18nContent + FILES.map(f => {
  const p = path.join(ROOT, f);
  if (!fs.existsSync(p)) { console.warn(`⚠  missing: ${f}`); return ''; }
  return `/* ── ${f} ── */\n${fs.readFileSync(p, 'utf8')}`;
}).join('\n\n').trimEnd();

let html = fs.readFileSync(OUT, 'utf8');
html = splice(html, 'CSS', cssBlock);
html = splice(html, 'LIBS', reactScripts());
html = splice(html, 'JSX', appScript(jsxContent, { env: true }));

writeOrCheck([[OUT, html]]);
