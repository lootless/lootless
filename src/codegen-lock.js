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
import { CryptoHash, JSONParse, JSONStringify, ReflectOwnKeys, StringPrototypeIncludes, StringPrototypeReplaceAll } from './primordials.js';

export const LOCK_FILE = 'lootless.codegen.lock';
const HASH = /^[0-9a-f]{64}$/;
// what a project root becomes in a hashed source; it holds NUL, which a recorded source would not
const ROOT = '\u0000ROOT\u0000';

/**
 * The forms a path inside the project root takes in generated source: the root followed by a separator, as is,
 * escaped in a string literal, with /, and as a URL. Only with the separator: a short root (/app) would otherwise
 * also match unrelated text.
 */
export function rootForms(roots) {
  const forms = new Set();
  for (const r of roots) {
    const posix = r.replace(/\\/g, '/');
    for (const sep of ['/', '\\']) forms.add(r + sep);
    forms.add(`${JSONStringify(r).slice(1, -1)}\\\\`);
    forms.add(`${posix}/`);
    forms.add(`${pathToFileURL(r).href}/`);
  }
  // longest first: one form can contain another
  return [...forms].filter((f) => f.length > 1).sort((a, b) => b.length - a.length);
}

/**
 * The hash of what one call would compile: the kind of function and its strings (a JSON array from the realm, so
 * where one argument ends is never in doubt), each with the project root replaced.
 */
export function sourceHash(kind, argsJson, forms) {
  const args = JSONParse(argsJson);
  for (let i = 0; i < args.length; i++) {
    let a = args[i];
    // a source that already holds the marker is hashed as it is, so it cannot pose as another
    if (!StringPrototypeIncludes(a, ROOT)) for (let j = 0; j < forms.length; j++) a = StringPrototypeReplaceAll(a, forms[j], ROOT);
    args[i] = a;
  }
  return CryptoHash('sha256', `${kind}\u0000${JSONStringify(args)}`, 'hex');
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
