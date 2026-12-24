# Third-party files

The `build.js` of every UI uses these copies (through `../page_build.js`), so no page loads a script from the
internet. All are MIT-licensed, taken
unchanged from the npm registry on Dec 24, 2026 after the registry's SHA-512 of each package matched.

| File | Package | In the pages | SHA-256 |
|---|---|---|---|
| `react.production.min.js` | `react` 18.3.1, `umd/` | yes | `d949f1c3687aedadcedac85261865f29b17cd273997e7f6b2bfc53b2f9d4c4dd` |
| `react-dom.production.min.js` | `react-dom` 18.3.1, `umd/` | yes | `35f4f974f4b2bcd44da73963347f8952e341f83909e4498227d4e26b98f66f0d` |
| `build/babel.min.js` | `@babel/standalone` 7.29.21 | no, compiles the JSX in `build.js` | `d3b11499d7ca53b34b456012c2d599395661e1bdfc36fdc15a5a84b551aa5828` |

To update one: replace the file and its row in this table, then run every `build.js` that uses it. React 19 has no `umd/` files.
