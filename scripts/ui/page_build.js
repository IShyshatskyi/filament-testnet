// page_build.js — what the build.js of every UI shares: React from vendor/ and JSX compiled at build time,
// so that no page loads a script from the internet or compiles itself in the browser.
'use strict';

const fs   = require('fs');
const path = require('path');

const VENDOR = path.join(__dirname, 'vendor');
const REACT_FILES = ['react.production.min.js', 'react-dom.production.min.js'].map(f => path.join(VENDOR, f));

function fail(msg) {
  console.error(`build.js: ${msg}`);
  process.exit(1);
}

// A script element ends at the first `</script`, wherever it stands; `<!--` changes how the rest is read.
function inlineScript(code, what) {
  if (/<\/script|<!--/i.test(code)) fail(`${what} contains "</script" or "<!--" and cannot be put into the page`);
  return `<script>\n${code.trimEnd()}\n</script>`;
}

const reactScripts = () => REACT_FILES.map(f => inlineScript(fs.readFileSync(f, 'utf8'), path.basename(f))).join('\n');

// `env: true` — older syntax too, in a function of its own; otherwise only the JSX is compiled and the
// top-level names stay global, as in a plain script element.
function compileJsx(jsx, { env = false } = {}) {
  const Babel = require('./vendor/build/babel.min.js');
  const react = ['react', { runtime: 'classic' }];
  const code = Babel.transform(jsx, {
    presets: env ? ['env', react] : [react],
    sourceType: env ? 'module' : 'script',
    comments: false,
    compact: false,
  }).code;
  return env ? `(function () {\n${code}\n})();` : code;
}

const appScript = (jsx, opts) => inlineScript(compileJsx(jsx, opts), 'the app code');

// Write the files, or with --check only compare them. `outputs`: [[absolute path, content], …]
function writeOrCheck(outputs) {
  const check = process.argv.includes('--check');
  for (const [file, content] of outputs) {
    const name = path.basename(file);
    if (!check) {
      fs.writeFileSync(file, content, 'utf8');
      console.log(`build.js: wrote ${path.relative(process.cwd(), file)} (${(content.length / 1024).toFixed(1)} KB)`);
    } else if (fs.existsSync(file) && fs.readFileSync(file, 'utf8') === content) {
      console.log(`build.js --check: ${name} is up to date ✓`);
    } else {
      fail(`--check: ${name} is out of sync with src/ — run: node build.js`);
    }
  }
}

module.exports = { REACT_FILES, reactScripts, compileJsx, appScript, writeOrCheck };
