#!/usr/bin/env node
// lootless-check: report code sinks that turn input into code, commands, queries, or markup (src/check.js).
//
//   lootless-check [--json | --markdown] [--since <ref> [--fail-on-widening]] [paths...]   (default: the current directory)
//
// --since <ref>: checks a change, as a pull request shows it: the working tree against the merge base of <ref> (origin/main
// in a pull request) and HEAD. Only findings the change brings in are reported: in a line it changed, in the arguments
// of a call it changed, or through an import it changed, and every finding in a file git does not track; the others
// are counted. It also compares the project's lootless.policy.json and lootless.codegen.lock with the merge base and
// lists what the change allows that was not allowed before, what it narrows, and new recorded code by package.
// Widening is reported, not failed, unless --fail-on-widening is given: it is often right, and it is what a reviewer
// should read (docs/ADOPTING.md has the CI recipe). --markdown writes the report for a pull request's summary
// ($GITHUB_STEP_SUMMARY).
//
// Scans .js, .mjs, .cjs, .ts, .mts, .cts, .jsx, .tsx files. While walking directories it skips node_modules,
// dot-directories, build output (dist, build, coverage, out), symbolic links, and files over 2MB (bundles); a path
// given explicitly is always scanned. Exit codes: 0 nothing found, 1 findings (CI fails until each is fixed or marked
// `// lootless-ignore <rule>: <reason>`), 2 files that could not be read (reported, the rest still scanned).
// Findings under a path and rule listed in the project's lootless.policy.json (check.ignore) are not reported; the
// JSON output counts them.
import { leaves } from '../src/paths.js';
import { existsSync, lstatSync, readdirSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { checkSource } from '../src/check.js';
import { findPolicy, loadPolicy, globMatcher, POLICY_FILE } from '../src/policy.js';
import { LOCK_FILE, SOURCES_DIR, parseLock, sourceMatches } from '../src/codegen-lock.js';
import { projectRoot } from '../src/project.js';
import { readText, jsonProblem, notInProject, visibleJson } from '../src/project-file.js';
import { policyChanges, lockChanges, describeChanges, visible } from '../src/policy-diff.js';
import { gitIn } from '../src/find-git.js';
import { changedSince } from '../src/changed-lines.js';

const EXT = /\.(c|m)?(j|t)sx?$/;
const SKIP_DIRS = new Set(['node_modules', 'dist', 'build', 'coverage', 'out']);
const MAX_BYTES = 2 * 2 ** 20;
const MAX_TEXT = 64 * 2 ** 20; // of a file named by a change, a policy, a lock, a recorded source
const args = process.argv.slice(2);
const usage = (why) => {
  process.stderr.write(`[lootless-check] ${why}\nusage: lootless-check [--json | --markdown] [--since <ref> [--fail-on-widening]] [paths...]\n`);
  process.exit(2);
};
let json = false;
let markdown = false;
let since = null;
let failOnWidening = false;
const roots = [];
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--json') json = true;
  else if (a === '--markdown') markdown = true;
  else if (a === '--fail-on-widening') failOnWidening = true;
  else if (a === '--since') {
    since = args[++i];
    // passed to git as one argument, never through a shell; a leading - would make it an option of git
    if (!since || since.startsWith('-')) usage('--since needs a git ref, such as origin/main');
  } else if (a.startsWith('--')) usage(`unknown option ${a}`);
  else roots.push(a);
}
if (json && markdown) usage('--json and --markdown cannot be used together');
if (failOnWidening && !since) usage('--fail-on-widening needs --since <ref>');
if (!roots.length) roots.push('.');

const results = [];
const errors = [];
const links = [];
const warnings = [];

// the policy of each file's project, loaded once per policy file
const policies = new Map();
let ignoredByPolicy = 0;
function ignoresFor(file) {
  const policyFile = findPolicy(file);
  if (!policyFile) return null;
  if (!policies.has(policyFile)) {
    try {
      const p = loadPolicy(policyFile);
      policies.set(policyFile, { dir: p.dir, rules: p.ignore.map((i) => ({ rule: i.rule, covers: globMatcher(i.path) })) });
    } catch (e) {
      errors.push(e.message);
      policies.set(policyFile, null);
    }
  }
  return policies.get(policyFile);
}

const ignoredInline = []; // findings a lootless-ignore comment covers
const scanned = new Set();
function scanFile(file) {
  try {
    scanned.add(realpathSync.native(file));
    const ignores = ignoresFor(file);
    const rel = ignores ? path.relative(ignores.dir, realpathSync(file)).split(path.sep).join('/') : null;
    for (const f of checkSource(readText(file, MAX_TEXT), { ignored: (i) => ignoredInline.push({ file, ...i }) })) {
      if (ignores?.rules.some((i) => i.rule === f.rule && i.covers(rel))) {
        ignoredByPolicy++;
        continue;
      }
      results.push({ file, ...f });
    }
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
    if (st.isSymbolicLink()) {
      links.push(p); // never followed: no loops, no scanning outside the tree
      continue;
    }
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
  // a root is never followed as a link: a change that turns src into a link elsewhere would otherwise scan nothing
  if (st.isSymbolicLink()) errors.push(`${root}: a symbolic link, not scanned (pass the folder it points to)`);
  else if (st.isDirectory()) walk(root);
  else if (EXT.test(root)) scanFile(root);
  else warnings.push(`${root}: not a JavaScript or TypeScript file, not scanned`);
}

/** Does a link lead to what this run scanned (a file, or a folder under one of the paths), or to no code? */
function leadsToScanned(link) {
  let target;
  try {
    target = realpathSync.native(link);
  } catch {
    return false; // nowhere, now
  }
  if (scanned.has(target)) return true;
  if (statSync(target).isDirectory()) return roots.some((r) => existsSync(r) && !leaves(path.relative(realpathSync.native(r), target)));
  return !EXT.test(target) && !EXT.test(link) && path.extname(link) !== ''; // without an extension, require() reads it as JavaScript
}
if (!since) for (const l of links) if (!leadsToScanned(l)) warnings.push(`${l}: a symbolic link, not followed (pass what it points to)`);

// --since: findings the change brings in, and the policy and lock of each path's project, now and at the merge base
let changes = null;
let unchanged = 0;
if (since) {
  try {
    const projectOf = (r) => {
      const start = path.resolve(r);
      return path.dirname(findPolicy(start) ?? path.join(statSync(start).isDirectory() ? projectRoot(path.join(start, '_')) : projectRoot(start), POLICY_FILE));
    };
    const dirs = [...new Set(roots.filter((r) => existsSync(r)).map(projectOf))];
    const diff = changedSince(dirs[0], since);
    // every file the change touched under a root is scanned, whatever the walk skips (dot-folders, build-output names,
    // files over 2MB): the walk's rules are for a whole tree, not for code a pull request adds
    const rootPaths = roots.filter((r) => existsSync(r)).map((r) => realpathSync.native(r));
    const under = (f, r) => {
      const rel = path.relative(r, f);
      return rel === '' || !leaves(rel);
    };
    for (const f of diff.files) {
      if (!EXT.test(f) || !existsSync(f)) continue;
      let real;
      try {
        real = realpathSync.native(f);
      } catch {
        continue;
      }
      if (scanned.has(real) || !rootPaths.some((r) => under(real, r))) continue;
      if (!lstatSync(f).isFile()) continue;
      scanFile(f);
    }
    // a link is not followed, so one the change adds could bring in code nobody has scanned
    for (const rel of diff.links) {
      const link = path.join(diff.top, rel);
      if (!lstatSync(link, { throwIfNoEntry: false })?.isSymbolicLink()) continue;
      const parent = realpathSync.native(path.dirname(link));
      if (!rootPaths.some((r) => under(path.join(parent, path.basename(link)), r))) continue;
      if (!leadsToScanned(link)) errors.push(`${rel}: a symbolic link this change added or changed, to what was not scanned (pass what it points to)`);
    }
    const kept = results.filter((r) => diff.isNew(r.file, r));
    unchanged = results.length - kept.length;
    results.splice(0, results.length, ...kept);
    const many = dirs.length > 1;
    const merged = { policy: { widened: [], narrowed: [], changed: [] }, lock: { added: [], removed: [] } };
    for (const dir of dirs) {
      const one = policySince(dir, diff.base, diff);
      // canonical, as diff.top is (a Windows short name in the working folder would make a path of ..)
      const tag = many ? `${path.relative(diff.top, realpathSync.native(dir)).split(path.sep).join('/') || '.'}: ` : '';
      for (const k of ['widened', 'narrowed', 'changed']) for (const x of one.policy[k]) merged.policy[k].push({ ...x, section: tag + x.section });
      for (const k of ['added', 'removed']) for (const x of one.lock[k]) merged.lock[k].push({ ...x, package: tag + x.package });
    }
    // a comment that keeps a finding out of this report is for the reviewer to read
    for (const i of ignoredInline) {
      if (!diff.isNew(i.file, i)) continue;
      const rel = path.relative(diff.top, realpathSync.native(i.file)).split(path.sep).join('/');
      merged.policy.widened.push({ section: 'lootless-ignore', says: `${rel}:${i.line} is not reported for ${i.rule}`, reason: i.reason });
    }
    changes = { ...merged, dir: dirs[0], ref: since, base: diff.base };
  } catch (e) {
    errors.push(`--since ${since}: ${e.message}`);
  }
}

function policySince(dir, base, diff) {
  const run = gitIn(dir);
  const git = (...a) => run(['-C', dir, ...a]);
  // a file the base does not have is no policy (or no lock) then: everything in it now is new
  const atRef = (name) => {
    try {
      return git('show', `${base}:./${name}`);
    } catch {
      return null;
    }
  };
  const now = (name) => {
    const file = path.join(dir, name);
    // a link out of the project would have pieces of another file in the report
    const why = notInProject(file, dir);
    if (why) throw new Error(`${name}: ${why}`);
    return existsSync(file) ? readText(file, MAX_TEXT) : null;
  };
  const parse = (text, what) => {
    if (text === null) return null;
    try {
      return JSON.parse(text);
    } catch (e) {
      throw new Error(`${POLICY_FILE} ${what}: not valid JSON (${jsonProblem(e)})`);
    }
  };
  // the lock before the change may be of version 1: a change that records it again shows every hash as new
  const lock = (text, anyVersion) => (text === null ? null : parseLock(text, { anyVersion }));
  const after = parse(now(POLICY_FILE), 'in the working tree');
  const policy = policyChanges(parse(atRef(POLICY_FILE), `at ${base.slice(0, 12)}`), after);
  // the files compare as text, but a path resolves through the filesystem: a link the change made at, above, or below
  // a path the policy names can point it at the app's code with the policy unchanged
  for (const section of ['write', 'read']) {
    const entries = after?.allow?.[section];
    if (!Array.isArray(entries)) continue;
    for (const e of entries) {
      if (typeof e?.path !== 'string') continue;
      const rel = path.relative(diff.top, path.resolve(realpathSync.native(dir), e.path)).split(path.sep).join('/');
      const link = diff.links.find((l) => l === rel || rel.startsWith(`${l}/`) || l.startsWith(`${rel}/`));
      if (link) policy.widened.push({ section: `allow.${section}`, says: `${e.path} goes through a symbolic link this change added or changed (${link}): it may now resolve elsewhere, to code included`, reason: typeof e.reason === 'string' ? e.reason : '' });
    }
  }
  // each new hash should have its source, as text that hashes to it, in lootless.codegen.sources/
  // the file of a hash: read only as a file of the project (not through a link), and matching the hash and the lock's
  // package for it
  const sourcesElsewhere = notInProject(path.join(dir, SOURCES_DIR), dir) !== null;
  const sourceOf = (h, pkg) => {
    if (sourcesElsewhere) return 'mismatch';
    const file = path.join(dir, SOURCES_DIR, `${h}.txt`);
    try {
      if (!lstatSync(file).isFile()) return 'mismatch';
    } catch {
      return 'missing';
    }
    return sourceMatches(readText(file, MAX_TEXT), h, pkg) ? 'ok' : 'mismatch';
  };
  const lockAfter = lock(now(LOCK_FILE));
  const changes = lockChanges(lock(atRef(LOCK_FILE), true), lockAfter, sourceOf);
  // every source file the change touched, not only those of new hashes: one rewritten for a hash already locked, or
  // one for a hash that is in no lock, is what a reviewer would otherwise read as the source
  const sourcesDir = path.join(dir, SOURCES_DIR);
  for (const f of diff.files) {
    const rel = path.relative(sourcesDir, f);
    if (leaves(rel) || !/^[0-9a-f]{64}\.txt$/.test(rel)) continue;
    const h = rel.slice(0, 64);
    const state = lockAfter?.has(h) ? sourceOf(h, lockAfter.get(h)) : 'not in the lock';
    if (state !== 'ok') policy.widened.push({ section: SOURCES_DIR, says: `${SOURCES_DIR}/${rel} changed and ${state === 'not in the lock' ? 'is for no hash in the lock' : state === 'missing' ? 'is gone' : 'does not match its hash and package'}: do not read it as the source`, reason: '' });
  }
  return { dir, policy, lock: changes };
}

const widened = changes ? changes.policy.widened.length + changes.lock.added.length : 0;
const sinceRef = changes ? `${changes.ref} (merge base ${changes.base.slice(0, 12)})` : null;
const unchangedNote = unchanged ? `${unchanged} finding(s) in code this change did not touch, not reported` : '';
if (json) process.stdout.write(`${visibleJson(JSON.stringify({ findings: results, errors, warnings, ignoredByPolicy, ...(changes ? { since: { ref: changes.ref, base: changes.base, unchanged, policy: changes.policy, lock: changes.lock } } : {}) }, null, 2))}\n`);
else if (markdown) {
  // the report for a pull request's summary; findings as code spans (a file name or message renders no markup)
  const span = (t) => `\`${visible(String(t).replace(/[\r\n]+/g, ' ')).replaceAll('`', "'")}\``;
  if (changes) process.stdout.write(`${describeChanges(changes, { markdown: true, ref: sinceRef })}\n\n`);
  process.stdout.write(`### lootless-check${changes ? ': findings this change brings in' : ''}\n\n${results.length ? results.map((r) => `- ${span(`${r.file}:${r.line}:${r.col}  ${r.rule}  ${r.message}`)}`).join('\n') : 'No findings.'}\n`);
  if (unchangedNote) process.stdout.write(`\n${unchangedNote}.\n`);
  for (const w of warnings) process.stdout.write(`- warning: ${span(w)}\n`);
  for (const e of errors) process.stdout.write(`- could not read ${span(e)}\n`);
} else {
  if (changes) process.stdout.write(`${describeChanges(changes, { ref: sinceRef })}\n`);
  // a line that starts with "::" is a command to GitHub Actions, and a file can be named so
  for (const r of results) process.stdout.write(`${visible(r.file).replace(/^::/, './::')}:${r.line}:${r.col}  ${r.rule}  ${r.message}\n`);
  for (const w of warnings) process.stderr.write(`[lootless-check] warning: ${visible(w)}\n`);
  for (const e of errors) process.stderr.write(`[lootless-check] could not read ${visible(e)}\n`);
  const ignoredNote = [ignoredByPolicy ? `${ignoredByPolicy} ignored by policy` : '', unchangedNote].filter(Boolean).join('; ');
  const notes = ignoredNote ? ` (${ignoredNote})` : '';
  const what = changes ? ' in this change' : '';
  process.stderr.write(results.length ? `[lootless-check] ${results.length} finding(s)${what}${notes}\n` : `[lootless-check] no findings${what}${notes}\n`);
}
process.exit(errors.length ? 2 : results.length || (failOnWidening && widened) ? 1 : 0);
