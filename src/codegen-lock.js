// lootless.codegen.lock: the code that packages in allow.codeGeneration may generate, by hash.
//
// A template engine, a schema compiler, or a router turns the same input into the same source every run: ejs the same
// template, ajv the same schema, find-my-way the same routes. A template injection is a source that was never seen. So
// the realm (src/preload.js) compiles a string only when its hash is in this file: code generation keeps working for
// what the app does, and a string an attacker shaped is refused before it becomes code.
//
//   {
//     "version": 1,
//     "sources": { "<sha256 of the source>": "ejs", ... }   (the value: the package that generated it, for reviewers)
//   }
//
// lootless-start --codegen record runs the app (or its tests) and adds what it generates; review a change to this file
// like a change to code. The project root in a source (ejs puts the template's file name in it) is replaced before
// hashing, so the file is the same on every machine with the same path separator: record on the OS you deploy to.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { CryptoHash, JSONParse, JSONStringify, ObjectGetPrototypeOf, ObjectSetPrototypeOf, ReflectOwnKeys, StringPrototypeIncludes, StringPrototypeReplaceAll } from './primordials.js';

export const LOCK_FILE = 'lootless.codegen.lock';
const HASH = /^[0-9a-f]{64}$/;
// what a project root becomes in a hashed source, one marker per form (each holds NUL, which a recorded source would
// not): a form put in place of another (the raw root, whose \ escapes the quote after it, for the escaped one) then
// changes the hash
const MARK = (form) => `\u0000ROOT:${form}\u0000`;

/**
 * The forms a path inside the project root takes in generated source: the root followed by a separator, as is,
 * escaped in a string literal, with /, and as a URL. Only with the separator: a short root (/app) would otherwise
 * also match unrelated text.
 */
export function rootForms(roots, platform = process.platform) {
  const forms = new Map(); // form → its kind
  for (const r of roots) {
    const posix = r.replace(/\\/g, '/');
    forms.set(r + '/', 'raw/');
    // \ separates only on Windows; elsewhere a root followed by \ is the root escaping the next character
    if (platform === 'win32') {
      forms.set(r + '\\', 'raw\\');
      forms.set(`${JSONStringify(r).slice(1, -1)}\\\\`, 'json');
    }
    forms.set(`${posix}/`, forms.get(`${posix}/`) ?? 'posix');
    forms.set(`${pathToFileURL(r).href}/`, 'url');
  }
  // longest first: one form can contain another
  return [...forms].filter(([f]) => f.length > 1).sort((a, b) => b[0].length - a[0].length).map(([form, kind]) => ({ form, mark: MARK(kind) }));
}

/**
 * The hash of what one call would compile: the kind of function and its strings (a JSON array from the realm, so
 * where one argument ends is never in doubt), each with the project root replaced.
 */
export function sourceHash(kind, argsJson, forms) {
  return hashCanonical(kind, canonicalArgs(argsJson, forms));
}

/** The arguments of one call as they are hashed: strings, the project root replaced by its markers. */
export function canonicalArgs(argsJson, forms) {
  const args = JSONParse(argsJson);
  // JSON.stringify of an array looks up toJSON through Array.prototype and Object.prototype, which app code can set
  // (to make any source hash as a recorded one): the array has no prototype, and its elements are strings
  ObjectSetPrototypeOf(args, null);
  for (let i = 0; i < args.length; i++) {
    let a = args[i];
    if (typeof a !== 'string') throw new TypeError('[lootless] code generation: arguments must be strings');
    // a source that already holds a marker is hashed as it is, so it cannot pose as another
    if (!StringPrototypeIncludes(a, '\u0000ROOT:')) for (let j = 0; j < forms.length; j++) a = StringPrototypeReplaceAll(a, forms[j].form, forms[j].mark);
    args[i] = a;
  }
  return args;
}

/** The hash of canonical arguments (an array without a prototype, or a plain array of strings). */
export function hashCanonical(kind, args) {
  if (ObjectGetPrototypeOf(args) !== null) ObjectSetPrototypeOf(args, null);
  return CryptoHash('sha256', `${kind}\u0000${JSONStringify(args)}`, 'hex');
}

// ── The recorded sources: lootless.codegen.sources/<hash>.txt, one file per hash, for a reviewer to read ──
//
// The lock holds hashes; a hash says nothing to a reviewer. --codegen record also writes each new source as text:
// the package, the kind of function, and each argument (the last is the body), each after a line with its length, so
// that the file is read as it is written and the hash can be computed from it again (lootless-check --since does, and
// names a new hash whose file is missing or does not match). The markers of the project root show as {{ROOT:form}}.
// Text, not .js: tools that read a project's .js files (TypeScript, linters, bundlers) leave it alone.

export const SOURCES_DIR = 'lootless.codegen.sources';
// "{{" in a source is written "{{!" first, so that only a marker reads as {{ROOT:...}}, and the text goes back exactly
const SHOWN = (m) => StringPrototypeReplaceAll(StringPrototypeReplaceAll(StringPrototypeReplaceAll(m, '{{', '{{!'), '\u0000ROOT:', '{{ROOT:'), '\u0000', '}}');
const HIDDEN = (t) => t.replace(/\{\{ROOT:([^}\n]{1,16})\}\}/g, '\u0000ROOT:$1\u0000').replaceAll('{{!', '{{');

/** The text of one recorded source. */
export function sourceText(hash, pkg, kind, args) {
  const shown = [];
  for (let i = 0; i < args.length; i++) shown.push(SHOWN(args[i]));
  let out = `lootless.codegen.lock source ${hash}\npackage: ${pkg}\nkind: ${kind}\n`;
  for (let i = 0; i < shown.length; i++) out += `--- ${i === shown.length - 1 ? 'body' : `parameter ${i + 1}`} (${shown[i].length} characters) ---\n${shown[i]}\n`;
  return out;
}

/** { hash, package, kind, args } from a source file's text, or null when it is not one. */
export function parseSourceText(text) {
  const head = /^lootless\.codegen\.lock source ([0-9a-f]{64})\npackage: ([^\n]*)\nkind: ([^\n]*)\n/.exec(text);
  if (!head) return null;
  const args = [];
  let at = head[0].length;
  const PART = /--- (?:body|parameter \d+) \((\d+) characters\) ---\n/y;
  while (at < text.length) {
    PART.lastIndex = at;
    const m = PART.exec(text);
    if (!m) return null;
    const start = at + m[0].length;
    const end = start + Number(m[1]);
    if (end > text.length || text[end] !== '\n') return null;
    args.push(HIDDEN(text.slice(start, end)));
    at = end + 1;
  }
  return { hash: head[1], package: head[2], kind: head[3], args };
}

/** Whether a source file's text is the source of its hash (recomputed, not taken from the file's first line). */
export function sourceMatches(text, hash) {
  const parsed = parseSourceText(text);
  return parsed !== null && parsed.hash === hash && hashCanonical(parsed.kind, parsed.args) === hash;
}

/** The lock's sources (hash → package), or null when there is no lock file. Throws on a malformed one. */
export function readLock(dir) {
  const file = path.join(dir, LOCK_FILE);
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
  return parseLock(text);
}

/** The sources (hash → package) of a lock's text. Throws on a malformed one. */
export function parseLock(text) {
  let raw;
  try {
    raw = JSONParse(text);
  } catch (e) {
    throw new Error(`[lootless] ${LOCK_FILE}: not valid JSON (${e.message})`);
  }
  if (raw === null || typeof raw !== 'object' || raw.version !== 1 || raw.sources === null || typeof raw.sources !== 'object' || Array.isArray(raw.sources)) {
    throw new Error(`[lootless] ${LOCK_FILE}: expected { "version": 1, "sources": { "<sha256>": "<package>" } }`);
  }
  const sources = new Map();
  const keys = ReflectOwnKeys(raw.sources);
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    if (typeof k !== 'string' || !HASH.test(k) || typeof raw.sources[k] !== 'string') throw new Error(`[lootless] ${LOCK_FILE}: sources: "${String(k)}" is not a sha256 naming a package`);
    sources.set(k, raw.sources[k]);
  }
  return sources;
}

/** The lock file's text for these sources, sorted so that a change shows as added and removed lines. */
export function lockText(sources) {
  const sorted = {};
  for (const k of [...sources.keys()].sort()) sorted[k] = sources.get(k);
  return `${JSON.stringify({ version: 1, sources: sorted }, null, 2)}\n`;
}
