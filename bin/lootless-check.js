#!/usr/bin/env node
// lootless-check: report code sinks that turn input into code, commands, queries, or markup (src/check.js).
//
//   lootless-check [--json] [paths...]      (default: the current directory)
//
// Scans .js, .mjs, .cjs, .ts, .mts, .cts, .jsx, .tsx files, skipping node_modules and dot-directories. Exits 1 when it
// finds something, so CI fails until each finding is fixed or marked `// lootless-ignore <rule>: <reason>`.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { checkSource } from '../src/check.js';

const EXT = /\.(c|m)?(j|t)sx?$/;
const args = process.argv.slice(2);
const json = args.includes('--json');
const roots = args.filter((a) => a !== '--json');
if (!roots.length) roots.push('.');

function* files(p) {
  const st = statSync(p);
  if (st.isFile()) {
    if (EXT.test(p)) yield p;
    return;
  }
  for (const name of readdirSync(p).sort()) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    yield* files(path.join(p, name));
  }
}

const results = [];
for (const root of roots) {
  for (const file of files(root)) {
    for (const f of checkSource(readFileSync(file, 'utf8'))) results.push({ file, ...f });
  }
}
if (json) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
else {
  for (const r of results) process.stdout.write(`${r.file}:${r.line}:${r.col}  ${r.rule}  ${r.message}\n`);
  process.stderr.write(results.length ? `[lootless-check] ${results.length} finding(s)\n` : '[lootless-check] no findings\n');
}
process.exit(results.length ? 1 : 0);
