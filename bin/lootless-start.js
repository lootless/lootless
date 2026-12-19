#!/usr/bin/env node
// lootless-start: run an app under Node's permission model and hardening flags, as a second layer under lockdown()
// (src/lockdown.js), enforced by Node itself rather than by replacing JavaScript functions.
//
//   lootless-start [options] app.js [app args...]
//
// By default the app may read its project (the nearest folder with a package.json, node_modules included) and write
// nowhere; it may not start processes or workers, load native addons, or turn strings into code, `__proto__` throws,
// and SIGUSR1 does not start the inspector. Options open what an app needs:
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
// outside the project.
import { spawn } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const FLAGS = new Set(['--allow-child-process', '--allow-worker', '--allow-addons', '--allow-code-generation', '--allow-proto']);
const usage = () => {
  process.stderr.write('usage: lootless-start [--allow-write dir] [--allow-read path] [--allow-child-process] [--allow-worker] [--allow-addons] [--allow-code-generation] [--allow-proto] app.js [args...]\n');
  process.exit(2);
};

const argv = process.argv.slice(2);
const writes = [];
const reads = [];
const on = new Set();
let i = 0;
for (; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--allow-write' || a === '--allow-read') {
    const v = argv[++i];
    if (!v) usage();
    if (!existsSync(v)) {
      process.stderr.write(`[lootless] ${a}: ${v} does not exist\n`);
      process.exit(2);
    }
    (a === '--allow-write' ? writes : reads).push(realpathSync(v));
  } else if (FLAGS.has(a)) on.add(a);
  else if (a.startsWith('--')) usage();
  else break;
}
const entry = argv[i];
if (!entry || !existsSync(entry)) usage();
const main = realpathSync(entry);

/** The project: the nearest folder above the entry with a package.json (falls back to the entry's folder). */
function projectRoot(file) {
  let dir = path.dirname(file);
  for (;;) {
    if (existsSync(path.join(dir, 'package.json'))) return dir;
    const up = path.dirname(dir);
    if (up === dir) return path.dirname(file);
    dir = up;
  }
}
const root = projectRoot(main);
// lootless itself may be installed outside the project (a linked or global install): it must stay readable
const lootless = fileURLToPath(new URL('..', import.meta.url));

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

const child = spawn(process.execPath, [...flags, main, ...argv.slice(i + 1)], { stdio: 'inherit', env: process.env });
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  try {
    process.on(sig, () => child.kill(sig));
  } catch {
    /* signal not supported on this platform */
  }
}
child.on('exit', (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  else process.exit(code ?? 1);
});
