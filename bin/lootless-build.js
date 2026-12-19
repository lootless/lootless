#!/usr/bin/env node
// lootless-build: compile a folder of templates ahead of time (src/build.js), so the app needs no code generation.
//
//   lootless-build views [--engine ejs|pug|handlebars|nunjucks] [--out views.compiled.cjs] [--options opts.json] [--check]
//
// --out defaults to <folder>.compiled.cjs beside the folder. --options is a JSON file of compiler options (ejs:
// delimiter, async, strict; pug: pretty; handlebars: strict, knownHelpers; nunjucks: autoescape). --check builds in
// memory and exits 1 if the file on disk differs (CI: a template changed without a rebuild).
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { buildViews, ENGINES } from '../src/build.js';

const fail = (message, code = 2) => {
  process.stderr.write(`[lootless-build] ${message}\n`);
  process.exit(code);
};
const usage = () => fail(`usage: lootless-build <views folder> [--engine ${Object.keys(ENGINES).join('|')}] [--out file.cjs] [--options file.json] [--check]`);

const argv = process.argv.slice(2);
let dir = null;
let engine;
let out = null;
let options = {};
let check = false;
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--engine' || a === '--out' || a === '--options') {
    const v = argv[++i];
    if (!v) usage();
    if (a === '--engine') engine = v;
    else if (a === '--out') out = v;
    else {
      try {
        options = JSON.parse(readFileSync(v, 'utf8'));
      } catch (e) {
        fail(`--options ${v}: ${e.message}`);
      }
      if (options === null || typeof options !== 'object' || Array.isArray(options)) fail(`--options ${v}: a JSON object of compiler options`);
    }
  } else if (a === '--check') check = true;
  else if (a.startsWith('--') || dir) usage();
  else dir = a;
}
if (!dir) usage();
if (!existsSync(dir) || !statSync(dir).isDirectory()) fail(`${dir} is not a folder`);
out ??= `${path.resolve(dir)}.compiled.cjs`;
if (!out.endsWith('.cjs')) fail('--out: a .cjs file (ejs templates use `with`, which ES modules do not allow)');

let text;
let names;
try {
  ({ text, names } = buildViews({ dir, out, engine, options }));
} catch (e) {
  fail(e.message.replace(/^\[lootless-build\] /, ''));
}
const count = names.length;
if (check) {
  const current = existsSync(out) ? readFileSync(out, 'utf8') : null;
  if (current !== text) fail(`${out} is out of date: run lootless-build ${dir} --out ${out}`, 1);
  process.stderr.write(`[lootless-build] ${out} is up to date (${count} templates)\n`);
} else {
  try {
    writeFileSync(out, text);
  } catch (e) {
    fail(`--out ${out}: ${e.code === 'ENOENT' ? 'the folder does not exist' : e.message}`);
  }
  process.stderr.write(`[lootless-build] ${count} templates → ${out}\n`);
}
