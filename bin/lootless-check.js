#!/usr/bin/env node
// lootless-check: report code sinks that turn input into code, commands, queries, or markup (src/check.js).
//
//   lootless-check [--json] [paths...]      (default: the current directory)
//
// Scans .js, .mjs, .cjs, .ts, .mts, .cts, .jsx, .tsx files. While walking directories it skips node_modules,
// dot-directories, build output (dist, build, coverage, out), symbolic links, and files over 2MB (bundles); a path
// given explicitly is always scanned. Exit codes: 0 nothing found, 1 findings (CI fails until each is fixed or marked
// `// lootless-ignore <rule>: <reason>`), 2 files that could not be read (reported, the rest still scanned).
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { checkSource } from '../src/check.js';

const EXT = /\.(c|m)?(j|t)sx?$/;
const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'coverage', 'out']);
const MAX_BYTES = 2 * 2 ** 20;
const args = process.argv.slice(2);
const json = args.includes('--json');
const roots = args.filter((a) => a !== '--json');
if (!roots.length) roots.push('.');

const results = [];
const errors = [];
const warnings = [];

function scanFile(file) {
  try {
    for (const f of checkSource(readFileSync(file, 'utf8'))) results.push({ file, ...f });
  } catch (e) {
    errors.push(`${file}: ${e.code ?? e.message}`);
  }
}

function walk(dir) {
  let names;
  try {
    names = readdirSync(dir).sort();
  } catch (e) {
    errors.push(`${dir}: ${e.code ?? e.message}`);
    return;
  }
  for (const name of names) {
    if (name.startsWith('.') || SKIP_DIRS.has(name)) continue;
    const p = path.join(dir, name);
    let st;
    try {
      st = lstatSync(p);
    } catch (e) {
      errors.push(`${p}: ${e.code ?? e.message}`);
      continue;
    }
    if (st.isSymbolicLink()) continue; // never followed: no loops, no scanning outside the tree
    if (st.isDirectory()) walk(p);
    else if (st.isFile() && EXT.test(name)) {
      if (st.size > MAX_BYTES) warnings.push(`${p}: skipped (over 2MB, likely a bundle; pass it explicitly to scan it)`);
      else scanFile(p);
    }
  }
}

for (const root of roots) {
  let st;
  try {
    st = lstatSync(root);
  } catch (e) {
    errors.push(`${root}: ${e.code ?? e.message}`);
    continue;
  }
  if (st.isDirectory()) walk(root);
  else if (EXT.test(root)) scanFile(root);
  else warnings.push(`${root}: not a JavaScript or TypeScript file, not scanned`);
}

if (json) process.stdout.write(`${JSON.stringify({ findings: results, errors, warnings }, null, 2)}\n`);
else {
  for (const r of results) process.stdout.write(`${r.file}:${r.line}:${r.col}  ${r.rule}  ${r.message}\n`);
  for (const w of warnings) process.stderr.write(`[lootless-check] warning: ${w}\n`);
  for (const e of errors) process.stderr.write(`[lootless-check] could not read ${e}\n`);
  process.stderr.write(results.length ? `[lootless-check] ${results.length} finding(s)\n` : '[lootless-check] no findings\n');
}
process.exit(errors.length ? 2 : results.length ? 1 : 0);
