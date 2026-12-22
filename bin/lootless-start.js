#!/usr/bin/env node
// lootless-start: run an app under Node's permission model and hardening flags, as a second layer under lockdown()
// (src/lockdown.js), enforced by Node itself rather than by replacing JavaScript functions.
//
//   lootless-start [options] app.js [app args...]
//
// By default the app may read its project (folder chosen below, node_modules included) and write nowhere; it may not
// start processes or workers, load native addons, or turn strings into code with eval/Function, `__proto__` is gone from objects,
// and SIGUSR1 does not start the inspector. What an app needs beyond that is declared in its lootless.policy.json
// (src/policy.js), which then is the only source of exceptions; without one, these options open it:
//   --root <dir>               the project folder the app may read (default: found from the entry, see projectRoot)
//   --allow-write <dir>        a directory the app may write (repeatable): uploads, SQLite files, logs
//   --allow-read <path>        another path the app may read (repeatable)
//   --allow-child-process      start processes: local isolation runners in development, serveCluster
//   --allow-worker             worker threads
//   --allow-addons             native addons (better-sqlite3, bcrypt, sharp, ...); on Linux also the files their loaders
//                              read to tell glibc from musl (PLATFORM_FILES: no secrets in them)
//   --allow-code-generation    eval / new Function (libraries that compile templates or validators)
//   --allow-proto              the __proto__ accessor (old libraries)
//   --allow-sqlite             node:sqlite, which the permission model does not reach: it reads and writes any file the
//                              user may, whatever --allow-write says
//   --gate <mode>              requests with two readings and forged internal headers, checked before the app sees them
//                              (src/start-gate.js): report (the default: said on stderr), enforce (refused), or off
//
// With a policy, packages in allow.codeGeneration, and any caller of vm, compile only code recorded in
// lootless.codegen.lock (src/codegen-lock.js); one more option:
//   --codegen record           run the app (or its tests) and add what it generates to lootless.codegen.lock
//   --codegen report           allow code that is not recorded, and say so on stderr (a first deploy)
//   --codegen enforce          the default: refuse it
//
// The permission model does not cover the network, and Node does not claim it as a boundary against code already
// running in the process; it removes the usual next steps after a bug: a shell, a web shell on disk, reading files
// outside the project. The V8 flag stops eval and Function; lockdown() (app.listen) refuses Module._compile on strings
// and code from writable directories, which it learns from LOOTLESS_WRITABLE, and makes new vm contexts refuse eval and
// Function too (Node allows them in every new context, whatever the flag). vm itself is not refused: lootless-check finds it.
import { leaves } from '../src/paths.js';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { constants as osConstants } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { projectRoot, isTop } from '../src/project.js';
import { findPolicy, loadPolicy, strayPolicy } from '../src/policy.js';
import { LOCK_FILE, SOURCES_DIR, readLock, lockText, hashCanonical, sourceText } from '../src/codegen-lock.js';
import { GATE_MODES } from '../src/start-gate.js';
import { nodeMessages } from '../src/node-version.js';
import { propose } from '../src/learn-proposal.js';

// node-gyp-build and detect-libc read these to choose a prebuilt binary, and fail when they cannot (permission errors
// are not 'missing')
const PLATFORM_FILES = ['/etc/alpine-release', '/etc/os-release', '/usr/lib/os-release', '/usr/bin/ldd'];
const FLAGS = new Set(['--allow-child-process', '--allow-worker', '--allow-addons', '--allow-code-generation', '--allow-proto', '--allow-sqlite']);
const fail = (message) => {
  process.stderr.write(`[lootless-start] ${message}\n`);
  process.exit(2);
};
const usage = () => fail('usage: lootless-start [--learn] [--codegen record|report|enforce] [--root dir] [--allow-write dir] [--allow-read path] [--allow-child-process] [--allow-worker] [--allow-addons] [--allow-code-generation] [--allow-proto] [--allow-sqlite] [--gate report|enforce|off] app.js [args...]');

const argv = process.argv.slice(2);
const writes = [];
const reads = [];
const on = new Set();
let rootOption = null;
let codegen = null;
let learn = false;
let gate = null;
let i = 0;
for (; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--allow-write' || a === '--allow-read' || a === '--root') {
    const v = argv[++i];
    if (!v) usage();
    if (!existsSync(v)) fail(`${a}: ${v} does not exist`);
    if (a === '--root') rootOption = realpathSync(v);
    else (a === '--allow-write' ? writes : reads).push(realpathSync(v));
  } else if (a === '--codegen') {
    codegen = argv[++i];
    if (!['record', 'report', 'enforce'].includes(codegen)) fail('--codegen: record, report, or enforce');
  } else if (a === '--gate') {
    gate = argv[++i];
    if (!GATE_MODES.includes(gate)) fail(`--gate: ${GATE_MODES.join(', ')}`);
  } else if (a === '--learn') learn = true;
  else if (FLAGS.has(a)) on.add(a);
  else if (a.startsWith('--')) usage();
  else break;
}
const entry = argv[i];
if (!entry || !existsSync(entry) || !statSync(entry).isFile()) usage();
// canonical (case, Windows short names), as the policy and lockdown compare paths
const main = realpathSync.native(entry);
const mainAsGiven = realpathSync(entry);

// --learn: the app runs without the permission model and V8's refusal, and what it uses becomes a proposed policy
if (learn) {
  if (/^production$/i.test(String(process.env.NODE_ENV ?? '').trim())) fail('--learn runs the app unprotected, to see what it uses: not with NODE_ENV=production (learn from your tests, in development or CI)');
  if (codegen || gate || on.size || writes.length || reads.length) fail('--learn takes no other option but --root: it learns what the app needs');
}

// With a policy file, it is the only source of exceptions: the options above would widen it out of review
const policyFile = findPolicy(main);
// one below the project root (a workspace package, an app below the repository's lockfile) would be ignored: refused
const stray = policyFile ? null : strayPolicy(main);
if (stray) fail(`${stray} is not at the project root (${projectRoot(main)}), so it would be ignored; put it next to the project's lockfile, or pass --root with the folder that holds both`);
let policy = null;
if (policyFile) {
  const opened = [...on, ...(writes.length ? ['--allow-write'] : []), ...(reads.length ? ['--allow-read'] : []), ...(rootOption ? ['--root'] : []), ...(gate ? ['--gate'] : [])];
  if (opened.length) fail(`${opened.join(', ')}: ${policyFile} is this app's policy; declare what it needs there (allow.*, gate), with a reason`);
  try {
    policy = loadPolicy(policyFile, { entry: main });
  } catch (e) {
    fail(e.message);
  }
  writes.push(...policy.write.map((w) => w.path));
  reads.push(...policy.read.map((r) => r.path));
  if (policy.addons.length) on.add('--allow-addons');
  if (policy.childProcess) on.add('--allow-child-process');
  if (policy.worker) on.add('--allow-worker');
  if (policy.proto) on.add('--allow-proto');
  if (policy.sqlite) on.add('--allow-sqlite');
  if (policy.codeGenerationEverywhere) on.add('--allow-code-generation');
}
// known vulnerabilities of this Node, which nothing below makes up for (src/node-version.js)
if (policy?.nodeAdvisories.mode !== 'off') {
  const { vulnerable, ended } = nodeMessages({ except: policy?.nodeAdvisories.except });
  if (ended) process.stderr.write(`[lootless-start] ${ended}\n`);
  if (vulnerable && policy?.nodeAdvisories.mode === 'enforce') fail(`${vulnerable}\n  or: name the CVEs that do not reach this app in nodeAdvisories.except of ${policyFile}, each with a reason`);
  if (vulnerable) process.stderr.write(`[lootless-start] ${vulnerable}\n`);
}
// the lock holds for the realm of allow.codeGeneration and for vm: with any policy that does not lift V8's refusal
const realm = policy && !policy.codeGenerationEverywhere;
const named = realm && policy.codeGeneration.length > 0;
if (codegen && !realm) fail(policy ? '--codegen: allow.codeGenerationEverywhere lifts the refusal for the whole process: there is nothing to record' : '--codegen: needs a lootless.policy.json (the lock sits next to it); an empty one is { "version": 1 }');
let lock = null;
// a lock of version 1, recorded again: its hashes are dropped, since those of paths no longer match
let relocked = false;
if (realm) {
  try {
    lock = readLock(policy.dir);
  } catch (e) {
    if (e.code !== 'LOOTLESS_LOCK_VERSION' || (codegen !== 'record' && codegen !== 'report')) fail(e.message);
    relocked = codegen === 'record';
    process.stderr.write(`[lootless-start] ${LOCK_FILE} is of version 1: ${relocked ? 'recording it again from what this run generates' : 'every source is reported'}\n`);
  }
  if (!lock && named && (codegen ?? 'enforce') === 'enforce') process.stderr.write(`[lootless-start] no ${LOCK_FILE}: the packages in allow.codeGeneration will be refused every source; record what the app generates with --codegen record\n`);
  // Node 22.19 to 22.22: while module hooks are registered (the realm's), a CommonJS module that require()s an ES module
  // (Lootless itself) fails to load: "request for './app.js' is not in cache". Fixed in Node 22.23.
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (named && major === 22 && minor < 23) process.stderr.write(`[lootless-start] Node ${process.versions.node}: with allow.codeGeneration, a CommonJS module that require()s an ES module (lootless, for one) fails to load (ERR_VM_MODULE_LINK_FAILURE), a bug of Node 22.19 to 22.22; use Node 22.23 or later, or 24\n`);
  if (codegen === 'record' || codegen === 'report') {
    // a production log shows only a hash: what runs there must have been recorded and reviewed before
    if (process.env.NODE_ENV === 'production') fail(`--codegen ${codegen} allows code that is not in ${LOCK_FILE}; not with NODE_ENV=production (record in development or staging, review the lock, then deploy it)`);
    process.stderr.write(`[lootless-start] --codegen ${codegen}: code not in ${LOCK_FILE} is allowed (development only)\n`);
  }
}

const root = rootOption ?? projectRoot(main);
if (isTop(root)) fail(`refusing ${root} as the project root (it would open everything below it); pass --root`);
if (leaves(path.relative(root, main))) fail(`${main} is outside the project root ${root}`);
// lootless itself may be installed outside the project (a linked or global install): it must stay readable
const lootless = realpathSync.native(fileURLToPath(new URL('..', import.meta.url)));
process.stderr.write(`[lootless-start] project root (readable): ${root}${writes.length ? `; writable: ${writes.join(', ')}` : ''}${policy ? `; policy: ${policy.file}` : ''}\n`);

// The permission model compares paths as written: grant each as given and by its canonical name (on Windows a folder
// can also be named in 8.3 form, C:\\PROGRA~1), so the app may use either
const forms = (list) => [...new Set(list.flatMap((p) => {
  try {
    return [p, realpathSync.native(p)];
  } catch {
    return [p];
  }
}))];
const flags = [
  '--permission',
  // a directory the app writes, it reads back too (uploads, SQLite files)
  ...forms([root, ...(rootOption ? [] : [projectRoot(mainAsGiven)]), lootless, ...reads, ...writes]).map((p) => `--allow-fs-read=${p}`),
  ...(on.has('--allow-addons') && process.platform === 'linux' ? PLATFORM_FILES.map((p) => `--allow-fs-read=${p}`) : []),
  ...forms(writes).map((p) => `--allow-fs-write=${p}`),
  '--disable-sigusr1',
];
if (on.has('--allow-child-process')) flags.push('--allow-child-process');
if (on.has('--allow-worker')) flags.push('--allow-worker');
if (on.has('--allow-addons')) flags.push('--allow-addons');
if (!on.has('--allow-code-generation')) flags.push('--disallow-code-generation-from-strings');
if (!on.has('--allow-proto')) flags.push('--disable-proto=delete'); // not throw: code of Node's own reads that name too
if (!on.has('--allow-sqlite')) {
  if (process.allowedNodeEnvironmentFlags.has('--experimental-sqlite')) flags.push('--no-experimental-sqlite');
  else process.stderr.write(`[lootless-start] Node ${process.versions.node} cannot switch node:sqlite off: the app can open any file its user may with it\n`);
}
// Before the app: with a policy, src/preload.js (native addons only from allow.addons from the first line, and the
// packages named in allow.codeGeneration get a realm where strings may become code; the rest keeps V8's refusal).
// Either way, V8's refusal of strings as code gets a message that names the package and the fix
// (src/codegen-refusal.js, alone without a policy: it loads in a few milliseconds)
flags.push(`--import=${new URL(policy ? '../src/preload.js' : '../src/codegen-refusal.js', import.meta.url).href}`);

// NODE_OPTIONS reaches the child too: permission options there would widen what the flags above grant
const env = { ...process.env, LOOTLESS_WRITABLE: forms(writes).join(path.delimiter) };
// lockdown() reads the policy too (native addons only from the packages it names)
if (policy) env.LOOTLESS_POLICY = policy.file;
else delete env.LOOTLESS_POLICY;
// the request gate (src/start-gate.js): with a policy, from its gate section
if (policy) delete env.LOOTLESS_GATE;
else env.LOOTLESS_GATE = gate ?? 'report';
env.LOOTLESS_PRELOAD = '1';
// V8's compiled code, cached in files that Node checks against a module's source by length and checksum only: whoever
// can write one runs code in place of that module. Off, whatever folder it would be in (module.enableCompileCache()
// then does nothing, and says so)
for (const k of Object.keys(env)) if (/^NODE_COMPILE_CACHE$/i.test(k)) delete env[k];
env.NODE_DISABLE_COMPILE_CACHE = '1';
delete env.LOOTLESS_CODEGEN;
delete env.LOOTLESS_CODEGEN_FD;
delete env.LOOTLESS_CODEGEN_KEY;
if (realm) env.LOOTLESS_CODEGEN = codegen ?? 'enforce';
// recorded hashes come back on a pipe, and this process writes the lock: the app gets no write access to it. The
// app can write to the pipe as well, so a line counts only with this run's key, which the preload takes out of the
// environment before the app's first line.
const recordKey = randomBytes(24).toString('base64url');
if (codegen === 'record') {
  env.LOOTLESS_CODEGEN_FD = '3';
  env.LOOTLESS_CODEGEN_KEY = recordKey;
}
if (env.NODE_OPTIONS) {
  const all = nodeOptions(env.NODE_OPTIONS);
  // as Node reads them: quotes removed, and _ in an option's name the same as -
  const permission = (o) => /^--(permission|experimental-permission|allow-)/.test(o.replace(/^(--[^=]*)/, (n) => n.replace(/_/g, '-')));
  const kept = all.filter((o) => !permission(o));
  if (kept.length !== all.length) process.stderr.write('[lootless-start] ignoring permission options in NODE_OPTIONS\n');
  if (kept.length) env.NODE_OPTIONS = kept.map((o) => (/[\s"\\]/.test(o) ? `"${o.replace(/(["\\])/g, '\\$1')}"` : o)).join(' ');
  else delete env.NODE_OPTIONS;
}

/** NODE_OPTIONS split as Node splits it: on spaces, with "double quotes" grouping and \ escaping inside them. */
function nodeOptions(text) {
  const out = [];
  let cur = null;
  for (let k = 0; k < text.length; k++) {
    const c = text[k];
    if (c === '"') {
      cur ??= '';
      for (k++; k < text.length && text[k] !== '"'; k++) cur += text[k] === '\\' && k + 1 < text.length ? text[++k] : text[k];
    } else if (/\s/.test(c)) {
      if (cur !== null) out.push(cur);
      cur = null;
    } else cur = (cur ?? '') + c;
  }
  if (cur !== null) out.push(cur);
  return out;
}

// --learn: none of the flags above; src/learn.js notes what the app uses, on the same kind of keyed pipe
if (learn) {
  flags.length = 0;
  flags.push('--disable-sigusr1', `--import=${new URL('../src/learn.js', import.meta.url).href}`);
  for (const k of ['LOOTLESS_PRELOAD', 'LOOTLESS_POLICY', 'LOOTLESS_WRITABLE', 'LOOTLESS_CODEGEN', 'LOOTLESS_GATE']) delete env[k];
  env.LOOTLESS_LEARN_FD = '3';
  env.LOOTLESS_LEARN_KEY = recordKey;
  env.LOOTLESS_LEARN_ROOT = realpathSync.native(root);
  process.stderr.write('[lootless-start] --learn: the app runs without the permission model or the refusal of code from strings, and what it uses is written down; run your tests through it, not production traffic\n');
}
// the pipe's lines: a line is looked for in the new chunk only (not the whole buffer again), and one longer than
// MAX_LINE is dropped (any process holding the pipe could send one without end)
const MAX_LINE = 64 * 2 ** 20;
let partial = [];
let partialLength = 0;
let skipping = false;
function splitLines(chunk) {
  const out = [];
  let from = 0;
  for (let nl = chunk.indexOf('\n'); nl !== -1; nl = chunk.indexOf('\n', from)) {
    const piece = chunk.slice(from, nl);
    if (!skipping && partialLength + piece.length <= MAX_LINE) out.push(partial.join('') + piece);
    partial = [];
    partialLength = 0;
    skipping = false;
    from = nl + 1;
  }
  const rest = chunk.slice(from);
  if (!skipping) {
    partialLength += rest.length;
    if (partialLength > MAX_LINE) {
      skipping = true;
      partial = [];
      partialLength = 0;
    } else if (rest) partial.push(rest);
  }
  return out;
}
const piped = codegen === 'record' || learn;
const child = spawn(process.execPath, [...flags, main, ...argv.slice(i + 1)], { stdio: piped ? ['inherit', 'inherit', 'inherit', 'pipe'] : 'inherit', env });
const learned = [];
let learnedDone = Promise.resolve();
if (learn) {
  learnedDone = new Promise((resolve) => {
    child.stdio[3].setEncoding('utf8');
    child.stdio[3].on('data', (chunk) => {
      const lines = splitLines(chunk);
      for (const line of lines) {
        const tab = line.indexOf('\t');
        if (tab < 0 || line.slice(0, tab) !== recordKey) continue;
        try {
          const use = JSON.parse(line.slice(tab + 1));
          if (use && typeof use.kind === 'string' && typeof use.value === 'string' && use.from && typeof use.from === 'object') learned.push(use);
        } catch {}
      }
    });
    child.stdio[3].on('close', resolve);
  });
}
/** --learn: the proposal, next to the policy (never the policy itself). */
function writeLearned() {
  const { proposal, notes, count } = propose(learned, { root: realpathSync.native(root), policy });
  const file = path.join(root, 'lootless.policy.proposed.json');
  // the app could have put a link here, to have this process overwrite another file: written next to it, then renamed
  // over it (a rename replaces a link, never follows it); a previous proposal is kept as .previous.json
  try {
    if (lstatSync(file).isFile()) renameSync(file, path.join(root, 'lootless.policy.proposed.previous.json'));
  } catch {}
  const temp = `${file}.${process.pid}.tmp`;
  writeFileSync(temp, `${JSON.stringify({ $comment: 'Proposed by lootless-start --learn. Nothing here is applied: write each reason, then copy what the app needs from "policy" into lootless.policy.json. "evidence" says where each use came from.', ...proposal }, null, 2)}\n`, { flag: 'wx' });
  renameSync(temp, file);
  process.stderr.write(`[lootless-start] --learn: ${count} entr${count === 1 ? 'y' : 'ies'} proposed in ${file}${policy ? ' (beyond what lootless.policy.json allows)' : ''}\n`);
  for (const n of notes) process.stderr.write(`[lootless-start] --learn: ${n}\n`);
}
const recorded = new Map();
let recordedDone = Promise.resolve();
if (codegen === 'record') {
  recordedDone = new Promise((resolve) => {
    child.stdio[3].setEncoding('utf8');
    child.stdio[3].on('data', (chunk) => {
      const lines = splitLines(chunk);
      for (const line of lines) {
        const [key, h, pkg, source] = line.split('\t');
        if (key !== recordKey || !/^[0-9a-f]{64}$/.test(h) || !pkg) continue;
        // the source, checked against its hash, becomes lootless.codegen.sources/<hash>.txt
        let text = null;
        try {
          const [kind, args] = JSON.parse(source);
          if (typeof kind === 'string' && Array.isArray(args) && args.every((a) => typeof a === 'string') && hashCanonical(kind, args) === h) text = sourceText(h, pkg, kind, args);
        } catch {}
        recorded.set(h, { pkg, text });
      }
    });
    child.stdio[3].on('close', resolve);
  });
}
/** --codegen record: add what the app generated to the lock (kept sorted, so a review sees added lines). */
function writeRecorded() {
  const sources = new Map(lock ?? []);
  let added = 0;
  let written = 0;
  const dir = path.join(policy.dir, SOURCES_DIR);
  // the folder is the project's, not a link to elsewhere: a link would have this process write where it points
  let dirOk = true;
  try {
    dirOk = !lstatSync(dir).isSymbolicLink() && lstatSync(dir).isDirectory();
  } catch {
    mkdirSync(dir, { recursive: true });
  }
  if (!dirOk) process.stderr.write(`[lootless-start] --codegen record: ${dir} is not a folder of the project (a link?): no source written\n`);
  else {
    // its files are text as written: a checkout that turns \n into \r\n changes nothing the hash covers, but say so
    const attributes = path.join(dir, '.gitattributes');
    try {
      writeFileSync(attributes, '* -text\n', { flag: 'wx' });
    } catch {}
  }
  for (const [h, { pkg, text }] of recorded) {
    if (!sources.has(h)) added++;
    sources.set(h, sources.get(h) ?? pkg);
    // a reviewer reads these: written for every source recorded, kept as they are when already there ('wx' does not
    // follow a link left at the name, dangling or not)
    if (text === null || !dirOk) continue;
    try {
      writeFileSync(path.join(dir, `${h}.txt`), text, { flag: 'wx' });
      written++;
    } catch {}
  }
  if (added || relocked) writeFileSync(path.join(policy.dir, LOCK_FILE), lockText(sources));
  if (written) process.stderr.write(`[lootless-start] --codegen record: ${written} source${written === 1 ? '' : 's'} written to ${SOURCES_DIR}/ (review them with the lock)\n`);
  process.stderr.write(`[lootless-start] --codegen record: ${added} new source${added === 1 ? '' : 's'} in ${LOCK_FILE} (${sources.size} in all)\n`);
}
// Forward termination signals to the app. Ctrl+C in a terminal already reaches it through the process group, so
// SIGINT is forwarded only when there is no terminal (a second SIGINT could cut its graceful shutdown short).
const forwarded = ['SIGTERM', 'SIGHUP', ...(process.stdin.isTTY ? [] : ['SIGINT'])];
const handlers = new Map();
for (const sig of forwarded) {
  const h = () => child.kill(sig);
  try {
    process.on(sig, h);
    handlers.set(sig, h);
  } catch {
    /* signal not supported on this platform */
  }
}
if (process.stdin.isTTY) process.on('SIGINT', () => {}); // the app handles Ctrl+C; wait for it to exit
child.on('exit', async (code, signal) => {
  if (learn) {
    await Promise.race([learnedDone, new Promise((resolve) => setTimeout(resolve, 2000).unref())]);
    writeLearned();
  }
  if (codegen === 'record') {
    // a process the app started may hold the pipe open after the app exits: wait for the rest briefly, not for it
    await Promise.race([recordedDone, new Promise((resolve) => setTimeout(resolve, 2000).unref())]);
    writeRecorded();
  }
  if (signal) {
    // exit like the app did (128 + signal number), so supervisors see the signal and not a clean exit
    for (const [sig, h] of handlers) process.off(sig, h);
    process.exit(128 + (osConstants.signals[signal] ?? 0));
  }
  process.exit(code ?? 1);
});
