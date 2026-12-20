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
//       "proto":        { "reason": "an old library reads __proto__" },
//       "egress":       [{ "to": "api.stripe.com:443", "reason": "payments" }, { "to": "10.0.0.0/8:5432", "reason": "the database" }],
//       "egressMetadata": { "reason": "the AWS SDK takes credentials from the instance role" }
//     },
//     "check": {
//       "ignore": [{ "rule": "dynamic-load", "path": "src/i18n/**", "reason": "locales from a fixed list" }]
//     }
//   }
//
// The policy is read from the project root only (a copy planted in a folder below it is ignored). Paths are relative
// to it and compared by their canonical names (case and Windows short names resolved). A write path may not hold
// code: the project root, package.json, node_modules, the entry file or a folder above it, or a package (a folder
// with a package.json or node_modules in it); code the app can write is code an attacker can plant.
//
// allow.egress is the other way round: without it the app may connect anywhere but cloud metadata; with it, only to
// the destinations listed (src/egress.js). createApp and guardEgress take it from here when a policy exists.
import { readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { projectRoot, isTop } from './project.js';
import { StringPrototypeSplit, StringPrototypeStartsWith, FsRealpathSyncNative } from './primordials.js';
import { LOCK_FILE } from './codegen-lock.js';
import { ConfigError, didYouMean } from './errors.js';
import { parseEgressEntry } from './egress-entry.js';

export const POLICY_FILE = 'lootless.policy.json';
const PACKAGE_NAME = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/;
const MIN_REASON = 4;
const MAX_GLOB = 200;
const MAX_GLOB_STARS = 8;

/** The canonical path: symlinks, case, and Windows short names (PROGRA~1) resolved. */
export const canonical = (p) => FsRealpathSyncNative(p);

/** Whether p is d or inside it (case-insensitive where the platform's paths are, on Windows). */
export const inside = (p, d) => {
  const rel = path.relative(d, p);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
};

const exists = (p) => {
  try {
    statSync(p);
    return true;
  } catch {
    return false;
  }
};

/** Every problem in a policy file, thrown once (as ConfigError, from createApp), each naming its field. */
class PolicyError extends ConfigError {
  constructor(file, problems) {
    super(file, problems, { named: true });
    this.name = 'PolicyError';
  }
}
const SKIP = Symbol('skip');

/**
 * The policy file for the project of `from` (an entry file or a directory), or null: lootless.policy.json in the
 * project root (see projectRoot), and only there: one below it could have been written by the app.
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
  if (isTop(root)) return null;
  const candidate = path.join(root, POLICY_FILE);
  return exists(candidate) ? candidate : null;
}

/**
 * The installed package a file belongs to, or null: the path below the project root must be node_modules/<name>
 * (or node_modules/@scope/<name>), repeated for nested installs, with pnpm's node_modules/.pnpm/<id>/node_modules/<name>.
 * A node_modules folder anywhere else (a package's vendor/node_modules/bcrypt) does not make a package of that name.
 */
export function packageOf(file, root) {
  // primordials: this runs in the module load hook, inside whatever code is loading a module
  const rel = path.relative(root, file);
  if (!rel || StringPrototypeStartsWith(rel, '..') || path.isAbsolute(rel)) return null;
  const parts = StringPrototypeSplit(rel, path.sep);
  let name = null;
  let i = 0;
  while (i < parts.length - 1 && parts[i] === 'node_modules') {
    if (parts[i + 1] === '.pnpm') {
      if (parts[i + 3] !== 'node_modules') return null;
      i += 3;
      continue;
    }
    if (typeof parts[i + 1] === 'string' && StringPrototypeStartsWith(parts[i + 1], '@')) {
      if (i + 3 > parts.length - 1) return null;
      name = `${parts[i + 1]}/${parts[i + 2]}`;
      i += 3;
    } else {
      name = parts[i + 1];
      i += 2;
    }
  }
  return i < parts.length && name ? name : null;
}

/**
 * Parse and check a policy file. Throws PolicyError naming the field on anything unknown, missing, or unsafe. With
 * the app's entry file, write paths that hold it are refused too.
 */
export function loadPolicy(file, { entry } = {}) {
  const name = path.basename(file);
  // Problems are collected: a field that fails is skipped (SKIP) and the rest of the file is still checked
  const found = [];
  const note = (where, message, fix) => found.push({ message: `${where ? `${where}: ` : ''}${message}`, fix });
  const fail = (where, message, fix) => {
    note(where, message, fix);
    throw SKIP;
  };
  const guard = (fn, fallback) => {
    try {
      return fn();
    } catch (e) {
      if (e === SKIP) return fallback;
      throw e;
    }
  };
  const finish = () => {
    if (found.length) throw new PolicyError(name, found);
  };
  let raw;
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'));
  } catch (e) {
    note('', `not valid JSON (${e.message})`);
    finish();
  }
  const dir = path.dirname(canonical(file));
  const object = (v, where) => {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) fail(where, 'must be an object');
    return v;
  };
  // an unknown key is noted, not fatal to its object: the object's other fields are still checked
  const only = (v, where, keys) => {
    for (const k of Object.keys(v)) {
      if (keys.includes(k)) continue;
      const near = didYouMean(k, keys);
      note(where, `unknown key "${k}" (known: ${keys.join(', ')})`, near ? `did you mean "${near}"?` : undefined);
    }
  };
  const reason = (v, where) => {
    if (typeof v.reason !== 'string' || v.reason.trim().length < MIN_REASON) fail(where, 'needs a "reason": why the app needs this (a reviewer reads it)', '"reason": "what needs it and why"');
    return v.reason.trim();
  };
  // each entry is checked on its own; a bad one is left out and reported, the others are still checked
  const list = (v, where, each) => {
    if (v === undefined) return [];
    if (!Array.isArray(v)) fail(where, 'must be an array', `"${where.split('.').pop()}": [ { ... } ]`);
    return v.map((e, i) => guard(() => each(object(e, `${where}[${i}]`), `${where}[${i}]`), SKIP)).filter((e) => e !== SKIP);
  };
  const section = (fn) => guard(fn, null);
  const switchEntry = (v, where) => {
    if (v === undefined) return null;
    object(v, where);
    only(v, where, ['reason']);
    return { reason: reason(v, where) };
  };
  const root = canonical(projectRoot(path.join(dir, '_')));
  const code = [root, path.join(root, 'package.json'), path.join(root, 'node_modules'), dir, canonical(file), path.join(dir, LOCK_FILE)];
  if (entry) code.push(canonical(entry));
  // a package folder in it (a workspace package, vendored code): its own folder or one up to PACKAGE_DEPTH below,
  // looking at up to PACKAGE_SCAN folders (a data folder can be large; packages sit near the top)
  const PACKAGE_DEPTH = 4;
  const PACKAGE_SCAN = 5000;
  const isPackage = (top) => {
    const queue = [[top, 0]];
    for (let seen = 0; queue.length && seen < PACKAGE_SCAN; seen++) {
      const [d, depth] = queue.shift();
      let entries;
      try {
        entries = readdirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      if (entries.some((e) => e.name === 'package.json' || e.name === 'node_modules')) return path.relative(top, d) || '.';
      if (depth < PACKAGE_DEPTH) for (const e of entries) if (e.isDirectory()) queue.push([path.join(d, e.name), depth + 1]);
    }
    return null;
  };
  const holdsCode = (p) => code.find((c) => inside(c, p)) ?? (inside(p, path.join(root, 'node_modules')) ? path.join(root, 'node_modules') : undefined) ?? ((d) => (d ? `a package: ${path.join(p, d)} has a package.json or node_modules` : undefined))(isPackage(p));
  const pathEntries = (v, where) =>
    list(v, where, (e, w) => {
      only(e, w, ['path', 'reason']);
      if (typeof e.path !== 'string' || !e.path) fail(w, 'needs a "path"', '"path": "./data"   (relative to the policy file)');
      const resolved = path.resolve(dir, e.path);
      if (!exists(resolved)) fail(w, `${e.path} does not exist`, 'create it first, or fix the path (relative to the policy file)');
      const p = canonical(resolved);
      // code the app can write is code an attacker can plant: no write path may hold the project's code
      const holds = where === 'allow.write' ? holdsCode(p) : undefined;
      if (holds) note(w, `${p} holds the app's code (${holds}): give the app a folder of its own, such as ./data`, '"path": "./data"');
      return { path: p, reason: reason(e, w) };
    });
  const packageEntries = (v, where, example) =>
    list(v, where, (e, w) => {
      only(e, w, ['package', 'reason']);
      if (typeof e.package !== 'string' || !PACKAGE_NAME.test(e.package)) fail(w, `needs a "package" name, such as "${example}" or "@scope/name"`, `"package": "${example}"`);
      return { package: e.package, reason: reason(e, w) };
    });

  if (guard(() => object(raw, ''), null) === null) finish();
  only(raw, '', ['$schema', 'version', 'allow', 'check']);
  if (raw.version !== 1) note('version', 'must be 1', '"version": 1');
  const allow = section(() => object(raw.allow ?? {}, 'allow')) ?? {};
  only(allow, 'allow', ['write', 'read', 'addons', 'codeGeneration', 'codeGenerationEverywhere', 'childProcess', 'worker', 'proto', 'egress', 'egressMetadata']);
  const check = section(() => object(raw.check ?? {}, 'check')) ?? {};
  only(check, 'check', ['ignore']);

  const policy = {
    file: canonical(file),
    dir,
    write: section(() => pathEntries(allow.write, 'allow.write')) ?? [],
    read: section(() => pathEntries(allow.read, 'allow.read')) ?? [],
    addons: section(() => packageEntries(allow.addons, 'allow.addons', 'bcrypt')) ?? [],
    codeGeneration: section(() => packageEntries(allow.codeGeneration, 'allow.codeGeneration', 'ejs')) ?? [],
    // the whole process: what --allow-code-generation did; prefer naming packages (src/preload.js)
    codeGenerationEverywhere: section(() => switchEntry(allow.codeGenerationEverywhere, 'allow.codeGenerationEverywhere')),
    childProcess: section(() => switchEntry(allow.childProcess, 'allow.childProcess')),
    worker: section(() => switchEntry(allow.worker, 'allow.worker')),
    proto: section(() => switchEntry(allow.proto, 'allow.proto')),
    // null: no list (anywhere but metadata); [] refuses every destination
    egress: allow.egress === undefined ? null : (section(() => list(allow.egress, 'allow.egress', (e, w) => {
      only(e, w, ['to', 'reason']);
      try {
        parseEgressEntry(e.to);
      } catch (err) {
        fail(w, `"to" ${err.message}`, '"to": "api.example.com:443"   (a host, *.domain, IP, or CIDR range, with an optional port)');
      }
      return { to: e.to.trim(), reason: reason(e, w) };
    })) ?? []),
    egressMetadata: section(() => switchEntry(allow.egressMetadata, 'allow.egressMetadata')),
    ignore: section(() => list(check.ignore, 'check.ignore', (e, w) => {
      only(e, w, ['rule', 'path', 'reason']);
      if (typeof e.rule !== 'string' || !/^[a-z-]+$/.test(e.rule)) fail(w, 'needs a "rule" (a lootless-check rule name)', '"rule": the rule name lootless-check printed, such as "eval"');
      if (typeof e.path !== 'string' || !e.path || path.isAbsolute(e.path) || e.path.split(/[\\/]/).includes('..')) fail(w, 'needs a "path": a glob relative to the policy file, such as "src/legacy/**"');
      if (e.path.length > MAX_GLOB || (e.path.match(/\*/g)?.length ?? 0) > MAX_GLOB_STARS) fail(w, `a glob of at most ${MAX_GLOB} characters and ${MAX_GLOB_STARS} *`);
      return { rule: e.rule, path: e.path.replace(/\\/g, '/').replace(/^\.\//, ''), reason: reason(e, w) };
    })) ?? [],
  };

  finish();
  return policy;
}

let current;
/**
 * The policy of the running app, loaded once: the one lootless-start named (LOOTLESS_POLICY), else the one in the
 * project of the entry file (process.argv[1]), so that `node app.js` follows it too; null when there is none. Throws
 * PolicyError when it is invalid.
 */
export function appPolicy() {
  if (current !== undefined) return current;
  const file = process.env.LOOTLESS_POLICY || (process.argv[1] ? findPolicy(process.argv[1]) : null);
  current = file ? loadPolicy(file) : null;
  return current;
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
