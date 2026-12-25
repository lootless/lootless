// lootless.codegen.lock: the code that packages in allow.codeGeneration may generate, by hash.
//
// A template engine, a schema compiler, or a router turns the same input into the same source every run: ejs the same
// template, ajv the same schema, find-my-way the same routes. A template injection is a source that was never seen. So
// the realm (src/preload.js) compiles a string only when its hash is in this file: code generation keeps working for
// what the app does, and a string an attacker shaped is refused before it becomes code.
//
//   {
//     "version": 2,
//     "sources": { "<sha256 of the source>": "ejs", ... }   (the value: the package that generated it, for reviewers)
//   }
//
// lootless-start --codegen record runs the app (or its tests) and adds what it generates; review a change to this file
// like a change to code. The project root in a source (ejs puts the template's file name in it) is replaced before
// hashing, and so are the separators of the path below it as JSON.stringify writes it (C:\\app\\views\\a.ejs on Windows,
// /app/views/a.ejs elsewhere), so the file is the same on every machine and every OS. Version 1 hashed the separators
// as they were: such a lock is recorded again.
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { readText, jsonProblem, onOtherHost, visible } from './project-file.js';
import { CryptoHash, JSONParse, JSONStringify, ObjectGetPrototypeOf, ObjectSetPrototypeOf, ReflectOwnKeys, StringPrototypeCharCodeAt, StringPrototypeIncludes, StringPrototypeIndexOf, StringPrototypeReplaceAll, StringPrototypeSlice, StringPrototypeStartsWith } from './primordials.js';

export const LOCK_FILE = 'lootless.codegen.lock';
const MAX_LOCK = 64 * 2 ** 20; // a hash and a name a line: hundreds of thousands of sources
export const LOCK_VERSION = 2;
const HASH = /^[0-9a-f]{64}$/;
// what a project root becomes in a hashed source, one marker per form (each holds NUL, which a recorded source would
// not): a form put in place of another (the raw root, whose \ escapes the quote after it, for the escaped one) then
// changes the hash
const MARK = (form) => `\u0000ROOT:${form}\u0000`;
// a separator of the path below the root, after the "path" marker: \\ on Windows and / elsewhere both become it, and
// nothing else does (a / after the root on Windows stays a /: in a regular expression literal it is not a \\)
const SEP = MARK('/');
/**
 * The forms a path inside the project root takes in generated source: the root followed by a separator, as is,
 * escaped in a string literal, with /, and as a URL. Only with the separator: a short root (/app) would otherwise
 * also match unrelated text.
 *
 * The path as JSON.stringify writes it is the same form on every OS: C:\\app\\ on Windows, /app/ elsewhere (where the
 * raw root is that form too). Its kind is "path", and the separators of the path below it are replaced as well (sep).
 * The other forms keep a kind of their own, Windows' only: the raw root with \ is not the escaped one in a string
 * literal, and C:/app/ is not C:\\app\\ in a regular expression literal.
 */
export function rootForms(roots, platform = process.platform) {
  const forms = new Map(); // form → its kind
  const win = platform === 'win32';
  for (const r of roots) {
    const posix = r.replace(/\\/g, '/');
    forms.set(r + '/', win ? 'raw/' : 'path');
    // \ separates only on Windows; elsewhere a root followed by \ is the root escaping the next character
    if (win) {
      forms.set(r + '\\', 'raw\\');
      forms.set(`${JSONStringify(r).slice(1, -1)}\\\\`, 'path');
    }
    forms.set(`${posix}/`, forms.get(`${posix}/`) ?? 'posix');
    forms.set(`${pathToFileURL(r).href}/`, 'url');
    // pug writes a file name with / as \u002F (js-stringify): a kind of its own, since a / ends a regular expression
    // literal and \u002F does not; on Windows the name has no / to escape, and pug's is the "path" form
    if (!win) forms.set(`${r.replaceAll('/', '\\u002F')}\\u002F`, 'path-u002F');
  }
  // longest first: one form can contain another
  return [...forms]
    .filter(([f]) => f.length > 1)
    .sort((a, b) => b[0].length - a[0].length)
    // without a prototype, and sep always its own: an Object.prototype.sep would otherwise reach separatorsBelow
    .map(([form, kind]) => ({ __proto__: null, form, mark: MARK(kind), sep: kind === 'path' ? (win ? '\\\\' : '/') : kind === 'path-u002F' ? '\\u002F' : undefined }));
}

// what a name in the path below the root may hold: not a control character, a space, a quote, a separator, or a
// character no file name on Windows holds (< > | * ? :), so that the path ends where code would go on
const notInName = (c) => c <= 32 || c === 127 || c === 34 || c === 39 || c === 96 || c === 92 || c === 47 || c === 60 || c === 62 || c === 124 || c === 42 || c === 63 || c === 58;

/** a with each separator of the path after each mark (names, each followed by sep) replaced by SEP. */
function separatorsBelow(a, mark, sep) {
  let out = '';
  let from = 0;
  let at;
  while ((at = StringPrototypeIndexOf(a, mark, from)) !== -1) {
    let k = at + mark.length;
    out += StringPrototypeSlice(a, from, k);
    for (;;) {
      let end = k;
      while (end < a.length && !notInName(StringPrototypeCharCodeAt(a, end))) end++;
      if (!StringPrototypeStartsWith(a, sep, end)) break;
      out += StringPrototypeSlice(a, k, end) + SEP;
      k = end + sep.length;
    }
    from = k;
  }
  return out + StringPrototypeSlice(a, from);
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
    // a source that already holds a marker would hash as the one with the root in its place: no generator writes one
    if (StringPrototypeIncludes(a, '\u0000ROOT:')) throw new TypeError('[lootless] code generation: a source holds the lock\'s root marker (NUL ROOT:)');
    for (let j = 0; j < forms.length; j++) a = StringPrototypeReplaceAll(a, forms[j].form, forms[j].mark);
    for (let j = 0; j < forms.length; j++) if (forms[j].sep !== undefined && StringPrototypeIncludes(a, forms[j].mark)) a = separatorsBelow(a, forms[j].mark, forms[j].sep);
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
// the package, the kind of function, then each parameter and the body, each after a line with its number of lines,
// every line of content prefixed with "| " (so that no content can read as a header), so that the file is read as it
// is written and the hash can be computed from it again (lootless-check --since does). What a reviewer could not see
// is shown: the project root as {{ROOT:form}}, and control, line-separator, bidi, and invisible characters as
// {{U+XXXX}}; a literal "{{" as "{{!". A file holding any of those characters raw is not a source (it could show one
// thing and hash to another, or show as binary in a diff). Carriage returns are ignored (a checkout may add them).
// Text, not .js: tools that read a project's .js files (TypeScript, linters, bundlers) leave it alone.

export const SOURCES_DIR = 'lootless.codegen.sources';
// what is escaped as {{U+XXXX}}: C0 controls but \n and \t, DEL and C1, zero-width and bidi controls, line and
// paragraph separators, the byte-order mark
const UNSEEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g;
const UNSEEN_RAW = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;
const hex = (c) => `{{U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}}}`;

/** A canonical argument as the file shows it. */
function shown(arg) {
  let t = StringPrototypeReplaceAll(arg, '{{', '{{!');
  // the root markers (\0ROOT:form\0) first, then every other character a reader would not see
  t = t.replace(/\u0000ROOT:([^\u0000\n]{1,16})\u0000/g, '{{ROOT:$1}}');
  return t.replace(UNSEEN, hex);
}
/** A shown argument back to the canonical one: one pass, so that no replacement is read again. */
function hidden(t) {
  return t.replace(/\{\{ROOT:([^}\n]{1,16})\}\}|\{\{U\+([0-9A-F]{4,6})\}\}|\{\{!/g, (m, root, code) => (root !== undefined ? `\u0000ROOT:${root}\u0000` : code !== undefined ? String.fromCodePoint(parseInt(code, 16)) : '{{'));
}

/** The text of one recorded source. */
export function sourceText(hash, pkg, kind, args) {
  let out = `lootless.codegen.lock source ${hash}\npackage: ${pkg}\nkind: ${kind}\n`;
  for (let i = 0; i < args.length; i++) {
    const lines = shown(args[i]).split('\n');
    out += `--- ${i === args.length - 1 ? 'body' : `parameter ${i + 1}`} (${lines.length} line${lines.length === 1 ? '' : 's'}) ---\n`;
    for (const line of lines) out += `| ${line}\n`;
  }
  return out;
}

/** { hash, package, kind, args } from a source file's text, or null when it is not one. */
export function parseSourceText(input) {
  const text = String(input).replace(/\r/g, '');
  if (UNSEEN_RAW.test(text)) return null;
  const head = /^lootless\.codegen\.lock source ([0-9a-f]{64})\npackage: ([^\n]*)\nkind: ([^\n]*)\n/.exec(text);
  if (!head) return null;
  const rows = text.slice(head[0].length).split('\n');
  if (rows.at(-1) !== '') return null; // ends with a line break
  rows.pop();
  const args = [];
  let r = 0;
  let body = false;
  while (r < rows.length) {
    if (body) return null; // nothing after the body
    const m = /^--- (body|parameter (\d+)) \((\d+) lines?\) ---$/.exec(rows[r]);
    if (!m) return null;
    // parameters numbered in order, then the body, last
    if (m[1] === 'body') body = true;
    else if (Number(m[2]) !== args.length + 1) return null;
    const n = Number(m[3]);
    if (n < 1 || r + 1 + n > rows.length) return null;
    const content = [];
    for (let k = r + 1; k <= r + n; k++) {
      if (!rows[k].startsWith('| ')) return null;
      content.push(rows[k].slice(2));
    }
    args.push(hidden(content.join('\n')));
    r += 1 + n;
  }
  if (!body) return null;
  return { hash: head[1], package: head[2], kind: head[3], args };
}

/**
 * Whether a source file's text is the source of its hash (recomputed, not taken from the file's first line), and,
 * when the lock's package for it is given, names that package.
 */
export function sourceMatches(text, hash, pkg) {
  const parsed = parseSourceText(text);
  return parsed !== null && parsed.hash === hash && (pkg === undefined || parsed.package === pkg) && hashCanonical(parsed.kind, parsed.args) === hash;
}

/**
 * The lock's sources (hash → package), or null when there is no lock file. Throws on a malformed one, and on one of
 * version 1 (with code LOOTLESS_LOCK_VERSION) unless anyVersion: its hashes of paths are those of one OS.
 */
export function readLock(dir, options) {
  const file = path.join(dir, LOCK_FILE);
  let text;
  if (onOtherHost(file, dir)) throw new Error(`[lootless] ${LOCK_FILE}: it is a link to another machine`);
  try {
    text = readText(file, MAX_LOCK);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    if (e.code?.startsWith('LOOTLESS_')) throw new Error(`[lootless] ${LOCK_FILE}: ${e.message}`);
    throw e;
  }
  return parseLock(text, options);
}

/** The sources (hash → package) of a lock's text. Throws on a malformed one, and as readLock on version 1. */
export function parseLock(text, { anyVersion = false } = {}) {
  let raw;
  try {
    raw = JSONParse(text);
  } catch (e) {
    throw new Error(`[lootless] ${LOCK_FILE}: not valid JSON (${jsonProblem(e)})`);
  }
  if (raw === null || typeof raw !== 'object' || (raw.version !== LOCK_VERSION && raw.version !== 1) || raw.sources === null || typeof raw.sources !== 'object' || Array.isArray(raw.sources)) {
    throw new Error(`[lootless] ${LOCK_FILE}: expected { "version": ${LOCK_VERSION}, "sources": { "<sha256>": "<package>" } }`);
  }
  if (raw.version === 1 && !anyVersion) {
    const e = new Error(`[lootless] ${LOCK_FILE}: version 1 (Lootless before 0.11) hashed the path separators of the OS it was recorded on; record it again: npx lootless-start --codegen record app.js, then review the change`);
    e.code = 'LOOTLESS_LOCK_VERSION';
    throw e;
  }
  const sources = new Map();
  const keys = ReflectOwnKeys(raw.sources);
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    if (typeof k !== 'string' || !HASH.test(k) || typeof raw.sources[k] !== 'string') throw new Error(`[lootless] ${LOCK_FILE}: sources: "${visible(k)}" is not a sha256 naming a package`);
    sources.set(k, raw.sources[k]);
  }
  return sources;
}

/** The lock file's text for these sources, sorted so that a change shows as added and removed lines. */
export function lockText(sources) {
  const sorted = {};
  for (const k of [...sources.keys()].sort()) sorted[k] = sources.get(k);
  return `${JSON.stringify({ version: LOCK_VERSION, sources: sorted }, null, 2)}\n`;
}
