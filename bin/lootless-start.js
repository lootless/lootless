#!/usr/bin/env node
// lootless-start: run an app under Node's permission model and hardening flags, as a second layer under lockdown()
// (src/lockdown.js), enforced by Node itself rather than by replacing JavaScript functions.
//
//   lootless-start [options] app.js [app args...]
//
// By default the app may read its project (folder chosen below, node_modules included) and write nowhere; it may not
// start processes or workers, load native addons, or turn strings into code with eval/Function, `__proto__` throws,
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
//
// The permission model does not cover the network, and Node does not claim it as a boundary against code already
// running in the process; it removes the usual next steps after a bug: a shell, a web shell on disk, reading files
// outside the project. The V8 flag stops eval and Function; lockdown() (app.listen) refuses Module._compile on strings
// and code from writable directories, which it learns from LOOTLESS_WRITABLE, and makes new vm contexts refuse eval and
// Function too (Node allows them in every new context, whatever the flag). vm itself is not refused: lootless-check finds it.
import { spawn } from 'node:child_process';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { constants as osConstants } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { projectRoot, isTop } from '../src/project.js';
import { findPolicy, loadPolicy } from '../src/policy.js';

// node-gyp-build and detect-libc read these to choose a prebuilt binary, and fail when they cannot (permission errors
// are not 'missing')
const PLATFORM_FILES = ['/etc/alpine-release', '/etc/os-release', '/usr/lib/os-release', '/usr/bin/ldd'];
const FLAGS = new Set(['--allow-child-process', '--allow-worker', '--allow-addons', '--allow-code-generation', '--allow-proto']);
const fail = (message) => {
  process.stderr.write(`[lootless-start] ${message}\n`);
  process.exit(2);
};
const usage = () => fail('usage: lootless-start [--root dir] [--allow-write dir] [--allow-read path] [--allow-child-process] [--allow-worker] [--allow-addons] [--allow-code-generation] [--allow-proto] app.js [args...]');

const argv = process.argv.slice(2);
const writes = [];
const reads = [];
const on = new Set();
let rootOption = null;
let i = 0;
for (; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--allow-write' || a === '--allow-read' || a === '--root') {
    const v = argv[++i];
    if (!v) usage();
    if (!existsSync(v)) fail(`${a}: ${v} does not exist`);
    if (a === '--root') rootOption = realpathSync(v);
    else (a === '--allow-write' ? writes : reads).push(realpathSync(v));
  } else if (FLAGS.has(a)) on.add(a);
  else if (a.startsWith('--')) usage();
  else break;
}
const entry = argv[i];
if (!entry || !existsSync(entry) || !statSync(entry).isFile()) usage();
// canonical (case, Windows short names), as the policy and lockdown compare paths
const main = realpathSync.native(entry);
const mainAsGiven = realpathSync(entry);

// With a policy file, it is the only source of exceptions: the options above would widen it out of review
const policyFile = findPolicy(main);
let policy = null;
if (policyFile) {
  const opened = [...on, ...(writes.length ? ['--allow-write'] : []), ...(reads.length ? ['--allow-read'] : []), ...(rootOption ? ['--root'] : [])];
  if (opened.length) fail(`${opened.join(', ')}: ${policyFile} is this app's policy; declare what it needs there (allow.*), with a reason`);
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
  if (policy.codeGenerationEverywhere) on.add('--allow-code-generation');
}

const root = rootOption ?? projectRoot(main);
if (isTop(root)) fail(`refusing ${root} as the project root (it would open everything below it); pass --root`);
if (path.relative(root, main).startsWith('..')) fail(`${main} is outside the project root ${root}`);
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
if (!on.has('--allow-proto')) flags.push('--disable-proto=throw');
// With a policy, src/preload.js runs before the app: native addons only from allow.addons from the first line, and the
// packages named in allow.codeGeneration get a realm where strings may become code (the rest keeps V8's refusal)
if (policy) flags.push(`--import=${new URL('../src/preload.js', import.meta.url).href}`);

// NODE_OPTIONS reaches the child too: permission options there would widen what the flags above grant
const env = { ...process.env, LOOTLESS_WRITABLE: forms(writes).join(path.delimiter) };
// lockdown() reads the policy too (native addons only from the packages it names)
if (policy) env.LOOTLESS_POLICY = policy.file;
else delete env.LOOTLESS_POLICY;
if (policy) env.LOOTLESS_PRELOAD = '1';
else delete env.LOOTLESS_PRELOAD;
if (env.NODE_OPTIONS) {
  const kept = env.NODE_OPTIONS.split(/\s+/).filter((o) => o && !/^--(permission|experimental-permission|allow-)/.test(o));
  if (kept.length !== env.NODE_OPTIONS.split(/\s+/).filter(Boolean).length) process.stderr.write('[lootless-start] ignoring permission options in NODE_OPTIONS\n');
  if (kept.length) env.NODE_OPTIONS = kept.join(' ');
  else delete env.NODE_OPTIONS;
}

const child = spawn(process.execPath, [...flags, main, ...argv.slice(i + 1)], { stdio: 'inherit', env });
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
child.on('exit', (code, signal) => {
  if (signal) {
    // exit like the app did (128 + signal number), so supervisors see the signal and not a clean exit
    for (const [sig, h] of handlers) process.off(sig, h);
    process.exit(128 + (osConstants.signals[signal] ?? 0));
  }
  process.exit(code ?? 1);
});
