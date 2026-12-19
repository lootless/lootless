// lootless.policy.json: the one place an app declares what it needs beyond the defaults, each with a reason.
//
// Every protection is on by default; the policy lists only exceptions, so a reviewer reads one file to see what an
// app may do, and a pull request that widens it shows up as a change to that file. lootless-start, lockdown, and
// lootless-check read it. When a policy file exists it is the only source of exceptions: lootless-start refuses its
// --allow-* options (declare them here instead).
//
//   {
//     "version": 1,
//     "allow": {
//       "write":        [{ "path": "./data", "reason": "uploads and the SQLite file" }],
//       "read":         [{ "path": "/etc/app/ca.pem", "reason": "the database's CA" }],
//       "addons":       [{ "package": "bcrypt", "reason": "password hashing" }],
//       "codeGeneration": [{ "package": "ejs", "reason": "templates compiled at run time" }],
//       "childProcess": { "reason": "image conversion with an external tool" },
//       "worker":       { "reason": "CPU-heavy reports off the event loop" },
//       "proto":        { "reason": "an old library reads __proto__" }
//     },
//     "check": {
//       "ignore": [{ "rule": "dynamic-load", "path": "src/i18n/**", "reason": "locales from a fixed list" }]
//     }
//   }
//
// Paths are relative to the policy file. A write path may not hold code (the project root, package.json,
// node_modules, or a folder above them): code the app can write is code an attacker can plant.
import { readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { projectRoot, isTop } from './project.js';

export const POLICY_FILE = 'lootless.policy.json';
const PACKAGE_NAME = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/;
const MIN_REASON = 4;

const exists = (p) => {
  try {
    statSync(p);
    return true;
  } catch {
    return false;
  }
};

class PolicyError extends Error {
  constructor(file, where, message) {
    super(`[lootless] ${file}: ${where ? `${where}: ` : ''}${message}`);
    this.name = 'PolicyError';
  }
}

/**
 * The policy file for the project of `from` (an entry file or a directory), or null: lootless.policy.json in the
 * project root (see projectRoot), or in a folder between `from` and it.
 */
export function findPolicy(from) {
  let start;
  try {
    start = realpathSync(from);
  } catch {
    return null;
  }
  const isDir = (() => {
    try {
      return statSync(start).isDirectory();
    } catch {
      return false;
    }
  })();
  const file = isDir ? path.join(start, '_') : start;
  const root = projectRoot(file);
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    const candidate = path.join(dir, POLICY_FILE);
    if (exists(candidate)) return candidate;
    if (dir === root || isTop(dir) || path.dirname(dir) === dir || path.relative(root, dir).startsWith('..')) return null;
  }
}

/** Parse and check a policy file. Throws PolicyError naming the field on anything unknown, missing, or unsafe. */
export function loadPolicy(file) {
  const name = path.basename(file);
  const fail = (where, message) => {
    throw new PolicyError(name, where, message);
  };
  let raw;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    fail('', `not valid JSON (${e.message})`);
  }
  const dir = path.dirname(realpathSync(file));
  const object = (v, where) => {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) fail(where, 'must be an object');
    return v;
  };
  const only = (v, where, keys) => {
    for (const k of Object.keys(v)) if (!keys.includes(k)) fail(where, `unknown key "${k}" (known: ${keys.join(', ')})`);
  };
  const reason = (v, where) => {
    if (typeof v.reason !== 'string' || v.reason.trim().length < MIN_REASON) fail(where, 'needs a "reason": why the app needs this (a reviewer reads it)');
    return v.reason.trim();
  };
  const list = (v, where) => {
    if (v === undefined) return [];
    if (!Array.isArray(v)) fail(where, 'must be an array');
    return v.map((e, i) => object(e, `${where}[${i}]`));
  };
  const switchEntry = (v, where) => {
    if (v === undefined) return null;
    object(v, where);
    only(v, where, ['reason']);
    return { reason: reason(v, where) };
  };
  const pathEntries = (v, where) =>
    list(v, where).map((e, i) => {
      const w = `${where}[${i}]`;
      only(e, w, ['path', 'reason']);
      if (typeof e.path !== 'string' || !e.path) fail(w, 'needs a "path"');
      const resolved = path.resolve(dir, e.path);
      if (!exists(resolved)) fail(w, `${e.path} does not exist`);
      return { path: realpathSync(resolved), reason: reason(e, w) };
    });

  object(raw, '');
  only(raw, '', ['$schema', 'version', 'allow', 'check']);
  if (raw.version !== 1) fail('version', 'must be 1');
  const allow = object(raw.allow ?? {}, 'allow');
  only(allow, 'allow', ['write', 'read', 'addons', 'codeGeneration', 'codeGenerationEverywhere', 'childProcess', 'worker', 'proto']);
  const check = object(raw.check ?? {}, 'check');
  only(check, 'check', ['ignore']);

  const policy = {
    file: realpathSync(file),
    dir,
    write: pathEntries(allow.write, 'allow.write'),
    read: pathEntries(allow.read, 'allow.read'),
    addons: list(allow.addons, 'allow.addons').map((e, i) => {
      const w = `allow.addons[${i}]`;
      only(e, w, ['package', 'reason']);
      if (typeof e.package !== 'string' || !PACKAGE_NAME.test(e.package)) fail(w, 'needs a "package" name, such as "bcrypt" or "@scope/name"');
      return { package: e.package, reason: reason(e, w) };
    }),
    codeGeneration: list(allow.codeGeneration, 'allow.codeGeneration').map((e, i) => {
      const w = `allow.codeGeneration[${i}]`;
      only(e, w, ['package', 'reason']);
      if (typeof e.package !== 'string' || !PACKAGE_NAME.test(e.package)) fail(w, 'needs a "package" name, such as "ejs" or "@scope/name"');
      return { package: e.package, reason: reason(e, w) };
    }),
    // the whole process: what --allow-code-generation did; prefer naming packages (src/codegen-hooks.js)
    codeGenerationEverywhere: switchEntry(allow.codeGenerationEverywhere, 'allow.codeGenerationEverywhere'),
    childProcess: switchEntry(allow.childProcess, 'allow.childProcess'),
    worker: switchEntry(allow.worker, 'allow.worker'),
    proto: switchEntry(allow.proto, 'allow.proto'),
    ignore: list(check.ignore, 'check.ignore').map((e, i) => {
      const w = `check.ignore[${i}]`;
      only(e, w, ['rule', 'path', 'reason']);
      if (typeof e.rule !== 'string' || !/^[a-z-]+$/.test(e.rule)) fail(w, 'needs a "rule" (a lootless-check rule name)');
      if (typeof e.path !== 'string' || !e.path || path.isAbsolute(e.path) || e.path.split(/[\\/]/).includes('..')) fail(w, 'needs a "path": a glob relative to the policy file, such as "src/legacy/**"');
      return { rule: e.rule, path: e.path.replace(/\\/g, '/').replace(/^\.\//, ''), reason: reason(e, w) };
    }),
  };

  // code the app can write is code an attacker can plant: no write path may hold the project's code
  const root = projectRoot(path.join(dir, '_'));
  const code = [root, path.join(root, 'package.json'), path.join(root, 'node_modules'), dir, policy.file];
  const inside = (p, d) => p === d || (!path.relative(d, p).startsWith('..') && !path.isAbsolute(path.relative(d, p)));
  policy.write.forEach((w, i) => {
    const holds = code.find((c) => inside(c, w.path)) ?? (inside(w.path, path.join(root, 'node_modules')) ? path.join(root, 'node_modules') : undefined);
    if (holds) fail(`allow.write[${i}]`, `${w.path} holds the app's code (${holds}): give the app a folder of its own, such as ./data`);
  });
  return policy;
}

/** A policy glob ('src/**', 'src/*.js', 'a/b.js') as a test on a path relative to the policy folder. */
export function globMatcher(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*' && glob[i + 1] === '*') {
      re += glob[i + 2] === '/' ? '(?:.*/)?' : '.*';
      i += glob[i + 2] === '/' ? 2 : 1;
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  const pattern = new RegExp(`^${re}$`);
  return (rel) => pattern.test(rel.replace(/\\/g, '/'));
}
