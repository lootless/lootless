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
//       "vm":           [{ "package": "jsdom", "reason": "runs a page's scripts, which cannot be recorded" }],
//       "childProcess": { "reason": "image conversion with an external tool" },
//       "worker":       { "reason": "CPU-heavy reports off the event loop" },
//       "proto":        { "reason": "an old library reads __proto__" },
//       "sqlite":       { "reason": "the app's database (node:sqlite opens any file the user may, whatever read and write say)" },
//       "egress":       [{ "to": "api.stripe.com:443", "reason": "payments" }, { "to": "10.0.0.0/8:5432", "reason": "the database" }],
//       "egressMetadata": { "reason": "the AWS SDK takes credentials from the instance role" }
//     },
//     "gate": { "mode": "enforce", "except": [{ "rule": "encoded-separator", "reason": "project paths hold %2F" }] },
//     "nodeAdvisories": { "mode": "enforce" },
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
import { leaves } from './paths.js';
import { lstatSync, readdirSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { projectRoot, isTop } from './project.js';
import { StringPrototypeSplit, StringPrototypeStartsWith, FsRealpathSyncNative } from './primordials.js';
import { LOCK_FILE } from './codegen-lock.js';
import { ConfigError, didYouMean } from './errors.js';
import { parseEgressEntry } from './egress-entry.js';
import { readText, jsonProblem, onOtherHost, visible } from './project-file.js';
import { GATE_MODES, GATE_RULES } from './start-gate.js';
import { headerKind } from './request-gate.js';
import { ADVISORY_MODES } from './node-version.js';

export const POLICY_FILE = 'lootless.policy.json';
const PACKAGE_NAME = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/;
const MAX_POLICY = 4 * 2 ** 20;
const MIN_REASON = 4;
const MAX_GLOB = 200;
const MAX_GLOB_STARS = 8;

/** The canonical path: symlinks, case, and Windows short names (PROGRA~1) resolved. */
export const canonical = (p) => FsRealpathSyncNative(p);

/** Whether p is d or inside it (case-insensitive where the platform's paths are, on Windows). */
export const inside = (p, d) => {
  const rel = path.relative(d, p);
  return rel === '' || !leaves(rel);
};

const isLink = (p) => {
  try {
    return lstatSync(p).isSymbolicLink();
  } catch {
    return false;
  }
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
export class PolicyError extends ConfigError {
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
  // (one that leads to another machine is there, and refused when it is loaded: to look at it would be to sign in there)
  // as is a link that leads nowhere: an app that has a policy does not start without it
  return onOtherHost(candidate, root) || exists(candidate) || isLink(candidate) ? candidate : null;
}

/**
 * The installed package a file belongs to, or null: the path below the project root must be node_modules/<name>
 * (or node_modules/@scope/<name>), repeated for nested installs, with pnpm's node_modules/.pnpm/<id>/node_modules/<name>.
 * A node_modules folder anywhere else (a package's vendor/node_modules/bcrypt) does not make a package of that name.
 */
export function packageOf(file, root) {
  // primordials: this runs in the module load hook, inside whatever code is loading a module
  const rel = path.relative(root, file);
  if (!rel || leaves(rel)) return null;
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
 * The package a native addon belongs to, counted only where that package is installed for the project: directly
 * under the root's node_modules (node_modules/<name>, node_modules/@scope/<name>), or in pnpm's store as the package
 * itself (node_modules/.pnpm/<name>@<version>/node_modules/<name>). A copy bundled inside another package
 * (node_modules/other/node_modules/<name>) is that package's code, not the one allow.addons names.
 */
export function installedPackageOf(file, root) {
  const rel = path.relative(root, file);
  if (!rel || leaves(rel)) return null;
  const parts = StringPrototypeSplit(rel, path.sep);
  if (parts[0] !== 'node_modules') return null;
  let i = 1;
  let store = null;
  if (parts[1] === '.pnpm') {
    if (parts[3] !== 'node_modules') return null;
    store = parts[2];
    i = 4;
  }
  const scoped = typeof parts[i] === 'string' && StringPrototypeStartsWith(parts[i], '@');
  const name = scoped ? `${parts[i]}/${parts[i + 1]}` : parts[i];
  const after = scoped ? i + 2 : i + 1;
  if (!name || after >= parts.length) return null;
  for (let j = after; j < parts.length; j++) if (parts[j] === 'node_modules') return null;
  // pnpm names a store folder after its package: @scope/name@1.0.0 as @scope+name@1.0.0
  if (store !== null && !StringPrototypeStartsWith(store, `${scoped ? `${parts[i]}+${parts[i + 1]}` : name}@`)) return null;
  return name;
}

/**
 * A lootless.policy.json in a folder between the entry and the project root: written for this app, but not where
 * lootless-start and createApp look (a workspace package, an app below a repository's root). Found so that it is not
 * silently ignored.
 */
export function strayPolicy(from) {
  let dir;
  try {
    const start = realpathSync(from);
    dir = statSync(start).isDirectory() ? start : path.dirname(start);
  } catch {
    return null;
  }
  const root = projectRoot(path.join(dir, '_'));
  for (let d = dir; d !== root && inside(d, root); d = path.dirname(d)) {
    if (exists(path.join(d, POLICY_FILE))) return path.join(d, POLICY_FILE);
    if (path.dirname(d) === d) break;
  }
  return null;
}

/**
 * Parse and check a policy file. Throws PolicyError naming the field on anything unknown, missing, or unsafe. With
 * the app's entry file, write paths that hold it are refused too.
 */
export function loadPolicy(file, { entry } = {}) {
  const name = path.basename(file);
  // Problems are collected: a field that fails is skipped (SKIP) and the rest of the file is still checked
  const found = [];
  const note = (where, message, fix) => found.push({ message: visible(`${where ? `${where}: ` : ''}${message}`), fix }); // names in it are the file's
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
  if (onOtherHost(file, path.dirname(file))) {
    note('', 'it is a link to another machine', 'keep the file itself in the project');
    finish();
  }
  try {
    raw = JSON.parse(readText(file, MAX_POLICY));
  } catch (e) {
    note('', e instanceof SyntaxError ? `not valid JSON (${jsonProblem(e)})` : `cannot be read (${e.code?.startsWith('LOOTLESS_') ? e.message : e.code})`);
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
  // looking at up to PACKAGE_SCAN folders (a data folder can be large; packages sit near the top). A module file as the
  // path itself is refused too. Modules inside a writable folder are not looked for here (a file named x.js uploaded
  // there would stop the app from starting): loading code from a writable folder is refused from the first line.
  const PACKAGE_DEPTH = 4;
  const PACKAGE_SCAN = 5000;
  const CODE_FILE = /\.(c|m)?(j|t)sx?$|\.node$|\.wasm$/i;
  const codeIn = (top) => {
    let st;
    try {
      st = statSync(top);
    } catch {
      return null;
    }
    if (st.isFile()) return CODE_FILE.test(top) ? `a module: ${top}` : null;
    const queue = [[top, 0]];
    for (let seen = 0; queue.length && seen < PACKAGE_SCAN; seen++) {
      const [d, depth] = queue.shift();
      let entries;
      try {
        entries = readdirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      const pkg = entries.find((e) => e.name === 'package.json' || e.name === 'node_modules');
      if (pkg) return `a package: ${d} has a ${pkg.name}`;
      if (depth < PACKAGE_DEPTH) for (const e of entries) if (e.isDirectory()) queue.push([path.join(d, e.name), depth + 1]);
    }
    return null;
  };
  const holdsCode = (p) => code.find((c) => inside(c, p)) ?? (inside(p, path.join(root, 'node_modules')) ? path.join(root, 'node_modules') : undefined) ?? codeIn(p) ?? undefined;
  const pathEntries = (v, where) =>
    list(v, where, (e, w) => {
      only(e, w, ['path', 'reason']);
      if (typeof e.path !== 'string' || !e.path) fail(w, 'needs a "path"', '"path": "./data"   (relative to the policy file)');
      const resolved = path.resolve(dir, e.path);
      if (onOtherHost(resolved, dir)) fail(w, `${e.path} is on a network share`, 'give it a drive letter (net use), and name that');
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
  only(raw, '', ['$schema', 'version', 'allow', 'gate', 'nodeAdvisories', 'check']);
  if (raw.version !== 1) note('version', 'must be 1', '"version": 1');
  const allow = section(() => object(raw.allow ?? {}, 'allow')) ?? {};
  only(allow, 'allow', ['write', 'read', 'addons', 'codeGeneration', 'codeGenerationEverywhere', 'vm', 'childProcess', 'worker', 'proto', 'sqlite', 'egress', 'egressMetadata']);
  const gate = section(() => object(raw.gate ?? {}, 'gate')) ?? {};
  only(gate, 'gate', ['mode', 'except', 'reason']);
  const advisories = section(() => object(raw.nodeAdvisories ?? {}, 'nodeAdvisories')) ?? {};
  only(advisories, 'nodeAdvisories', ['mode', 'except', 'reason']);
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
    // packages that may compile any string with vm, recorded or not (src/codegen-refusal.js guardVm); the rest compile
    // only what lootless.codegen.lock holds
    vm: section(() => packageEntries(allow.vm, 'allow.vm', 'jsdom')) ?? [],
    childProcess: section(() => switchEntry(allow.childProcess, 'allow.childProcess')),
    worker: section(() => switchEntry(allow.worker, 'allow.worker')),
    proto: section(() => switchEntry(allow.proto, 'allow.proto')),
    // node:sqlite: Node's permission model does not reach it
    sqlite: section(() => switchEntry(allow.sqlite, 'allow.sqlite')),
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
    // requests, checked before the app sees them (src/start-gate.js)
    gate: section(() => {
      const mode = gate.mode ?? 'report';
      if (!GATE_MODES.includes(mode)) fail('gate.mode', `must be ${GATE_MODES.map((m) => `"${m}"`).join(', ')}`, '"mode": "enforce"');
      if (mode === 'off') reason(gate, 'gate');
      const except = list(gate.except, 'gate.except', (e, w) => {
        only(e, w, ['rule', 'header', 'reason']);
        if ((e.rule === undefined) === (e.header === undefined)) fail(w, 'needs a "rule" or a "header" (one of them)', '"rule": "encoded-separator"');
        if (e.rule !== undefined && !GATE_RULES.includes(e.rule)) fail(w, `unknown rule ${JSON.stringify(e.rule)} (known: ${GATE_RULES.join(', ')})`);
        if (e.header !== undefined && (typeof e.header !== 'string' || !/^[a-z0-9-]+$/i.test(e.header) || headerKind(e.header.toLowerCase()) !== 'internal')) fail(w, 'needs a "header" that the gate takes out, such as "x-http-method-override"');
        reason(e, w);
        return e.rule === undefined ? { header: e.header.toLowerCase() } : { rule: e.rule };
      });
      return { mode, except: except.filter((e) => e.rule).map((e) => e.rule), headers: except.filter((e) => e.header).map((e) => e.header) };
    }) ?? { mode: 'enforce', except: [], headers: [] },
    // known vulnerabilities of the running Node (src/node-version.js)
    nodeAdvisories: section(() => {
      const mode = advisories.mode ?? 'report';
      if (!ADVISORY_MODES.includes(mode)) fail('nodeAdvisories.mode', `must be ${ADVISORY_MODES.map((m) => `"${m}"`).join(', ')}`, '"mode": "enforce"');
      if (mode === 'off') reason(advisories, 'nodeAdvisories');
      const except = list(advisories.except, 'nodeAdvisories.except', (e, w) => {
        only(e, w, ['cve', 'reason']);
        if (typeof e.cve !== 'string' || !/^CVE-\d{4}-\d{4,}$/.test(e.cve)) fail(w, 'needs a "cve"', '"cve": "CVE-2026-12345"');
        reason(e, w);
        return e.cve;
      });
      return { mode, except };
    }) ?? { mode: 'enforce', except: [] },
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

// the policy lootless-start named, as it was when this module loaded (before app code, under lootless-start)
const LAUNCH_POLICY = process.env.LOOTLESS_POLICY || '';
let current;
/**
 * The policy of the running app, loaded once: the one lootless-start named (LOOTLESS_POLICY), else the one in the
 * project of the entry file (process.argv[1]), else of the working folder (a launcher or `node -e` outside the
 * project), so that `node app.js` follows it too; null when there is none. Throws PolicyError when it is invalid,
 * and an error when a policy file sits below the project root, where it would be ignored.
 */
export function appPolicy() {
  if (current !== undefined) return current;
  let file = LAUNCH_POLICY;
  if (!file) {
    for (const from of [process.argv[1], process.cwd()]) {
      if (!from) continue;
      const stray = strayPolicy(from);
      if (stray) throw new PolicyError(POLICY_FILE, [{ message: `${stray} is not at the project root (${projectRoot(path.join(path.dirname(stray), '_'))}), so it would be ignored`, fix: 'put lootless.policy.json next to the package-lock.json of the project, or start the app with lootless-start from the folder of its own lockfile' }]);
      file = findPolicy(from);
      if (file) break;
    }
  }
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
