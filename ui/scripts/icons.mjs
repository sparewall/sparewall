// The icon font, cut down to the icons the UI shows (#479). Material
// Symbols is 4 MB with every icon and axis; the UI uses a few dozen
// icons at one weight.
//
//   node scripts/icons.mjs          write src/icons/ from the material-symbols package
//   node scripts/icons.mjs --check  fail if src/icons/icons.json misses an icon in use
//
// Writing needs fontTools (Fedora's python3-fonttools and python3-brotli). Without them on the host, in a container:
//
//   podman run --rm -v "$PWD:/ui:Z" -w /ui quay.io/fedora/fedora:45 sh -c \
//     'dnf -yq install nodejs python3-fonttools python3-brotli && node scripts/icons.mjs'
//
// The icons in use are the ligatures in mat-icon elements, the quoted
// names in their bindings, and the names the code picks them from: an
// `icon: '…'` property, a `…_ICON` table, and a `?? '…'` fallback where
// an icon is chosen. JSONForms' renderers' icons count too.

import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const ui = join(here, '..');
const out = join(ui, 'src/icons');
const manifest = join(out, 'icons.json');
const font = join(out, 'material-symbols-outlined.woff2');
const source = join(ui, 'node_modules/material-symbols/material-symbols-outlined.woff2');

const NAME = /^[a-z0-9_]+$/;

function files(dir, keep) {
  const all = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) all.push(...files(p, keep));
    else if (keep(e.name)) all.push(p);
  }
  return all;
}

/** The icon names a template or a source file can show. */
export function iconsIn(text) {
  const names = new Set();
  // Not a call's argument, as `can('operator')` is.
  const quoted = (s) => [...s.matchAll(/(?<!\()'([a-z0-9_]+)'/g)].map((m) => m[1]);
  for (const [, inner] of text.matchAll(/<mat-icon\b[^>]*>([^<]*)<\/mat-icon>/g)) {
    const t = inner.trim();
    if (NAME.test(t)) names.add(t);
    for (const [, b] of t.matchAll(/\{\{([^}]*)\}\}/g)) quoted(b).forEach((n) => names.add(n));
  }
  for (const [, n] of text.matchAll(/\bicon:\s*'([a-z0-9_]+)'/g)) names.add(n);
  for (const [, body] of text.matchAll(/_ICON\b[^=]*=\s*\{([^}]*)\}/g)) {
    quoted(body).forEach((n) => names.add(n));
  }
  for (const [, n] of text.matchAll(/[iI]con\b.*\?\?\s*'([a-z0-9_]+)'/g)) names.add(n);
  return names;
}

function inUse() {
  const names = new Set();
  const ours = files(join(ui, 'src/app'), (f) => /\.(ts|html)$/.test(f) && !f.endsWith('.spec.ts'));
  const theirs = files(join(ui, 'node_modules/@jsonforms/angular-material'), (f) =>
    /\.m?js$/.test(f),
  );
  for (const f of [...ours, ...theirs])
    iconsIn(readFileSync(f, 'utf8')).forEach((n) => names.add(n));
  return [...names].sort();
}

const want = inUse();

if (process.argv.includes('--check')) {
  const have = new Set(JSON.parse(readFileSync(manifest, 'utf8')).icons);
  const missing = want.filter((n) => !have.has(n));
  if (missing.length) {
    console.error(
      `src/icons/ has no ${missing.join(', ')}: run \`npm run icons\` (see scripts/icons.mjs)`,
    );
    process.exit(1);
  }
  process.exit(0);
}

execFileSync('python3', [join(here, 'icons-subset.py'), source, font, ...want], {
  stdio: 'inherit',
});
const version = JSON.parse(
  readFileSync(join(ui, 'node_modules/material-symbols/package.json'), 'utf8'),
).version;
writeFileSync(
  manifest,
  JSON.stringify({ source: `material-symbols ${version}`, icons: want }, null, 2) + '\n',
);
console.log(`${want.length} icons: ${want.join(' ')}`);
