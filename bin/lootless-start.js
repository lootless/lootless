#!/usr/bin/env node
// lootless-start: run an app under Node's permission model and hardening flags, as a second layer under lockdown()
// (src/lockdown.js), enforced by Node itself rather than by replacing JavaScript functions.
//
//   lootless-start [options] app.js [app args...]
//
// By default the app may read its project (folder chosen below, node_modules included) and write nowhere; it may not
// start processes or workers, load native addons, or turn strings into code with eval/Function, `__proto__` throws,
// and SIGUSR1 does not start the inspector. Options open what an app needs:
//   --root <dir>               the project folder the app may read (default: found from the entry, see projectRoot)
//   --allow-write <dir>        a directory the app may write (repeatable): uploads, SQLite files, logs
//   --allow-read <path>        another path the app may read (repeatable)
//   --allow-child-process      start processes: local isolation runners in development, serveCluster
//   --allow-worker             worker threads
//   --allow-addons             native addons (better-sqlite3, bcrypt, sharp, ...)
//   --allow-code-generation    eval / new Function (libraries that compile templates or validators)
//   --allow-proto              the __proto__ accessor (old libraries)
//
// The permission model does not cover the network, and Node does not claim it as a boundary against code already
// running in the process; it removes the usual next steps after a bug: a shell, a web shell on disk, reading files
// outside the project. The V8 flag stops eval and Function; vm and Module._compile are lockdown()'s to refuse.
import { spawn } from 'node:child_process';
import { existsSync, realpathSync, statSync } from 'node:fs';
import { homedir, constants as osConstants } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
const main = realpathSync(entry);

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];
const isTop = (dir) => dir === path.parse(dir).root || dir === homedir();

/**
 * The project: the outermost folder above the entry that has a package.json together with node_modules or a lockfile
 * (a workspace root, where dependencies are hoisted), else the nearest folder with a package.json (a dist/package.json
 * that only sets "type" is not enough on its own), else the entry's folder. Never the home folder or a filesystem root:
 * a stray package.json there would open everything below it.
 */
function projectRoot(file) {
  let nearest = null;
  let outermost = null;
  for (let dir = path.dirname(file); !isTop(dir); dir = path.dirname(dir)) {
    if (!existsSync(path.join(dir, 'package.json'))) continue;
    nearest ??= dir;
    if (existsSync(path.join(dir, 'node_modules')) || LOCKFILES.some((f) => existsSync(path.join(dir, f)))) outermost = dir;
  }
  return outermost ?? nearest ?? path.dirname(file);
}
const root = rootOption ?? projectRoot(main);
if (isTop(root)) fail(`refusing ${root} as the project root (it would open everything below it); pass --root`);
if (path.relative(root, main).startsWith('..')) fail(`${main} is outside the project root ${root}`);
// lootless itself may be installed outside the project (a linked or global install): it must stay readable
const lootless = fileURLToPath(new URL('..', import.meta.url));
process.stderr.write(`[lootless-start] project root (readable): ${root}${writes.length ? `; writable: ${writes.join(', ')}` : ''}\n`);

const flags = [
  '--permission',
  ...[root, lootless, ...reads].map((p) => `--allow-fs-read=${p}`),
  ...writes.map((p) => `--allow-fs-write=${p}`),
  '--disable-sigusr1',
];
if (on.has('--allow-child-process')) flags.push('--allow-child-process');
if (on.has('--allow-worker')) flags.push('--allow-worker');
if (on.has('--allow-addons')) flags.push('--allow-addons');
if (!on.has('--allow-code-generation')) flags.push('--disallow-code-generation-from-strings');
if (!on.has('--allow-proto')) flags.push('--disable-proto=throw');

// NODE_OPTIONS reaches the child too: permission options there would widen what the flags above grant
const env = { ...process.env };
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
