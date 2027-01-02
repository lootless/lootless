// The Node options that hold a process to what it needs: the one place that writes them, for the app (lootless-start,
// from the policy), for sandboxes (src/isolation/child.js), and for the key server (lootless-keyd). A need nobody names
// stays refused, so a permission that a later Node adds is refused everywhere until it is granted here.
import { realpathSync } from 'node:fs';

const known = (flag) => process.allowedNodeEnvironmentFlags.has(flag);

// node-gyp-build and detect-libc read these to choose a prebuilt binary, and fail when they cannot (permission errors
// are not 'missing')
const PLATFORM_FILES = ['/etc/alpine-release', '/etc/os-release', '/usr/lib/os-release', '/usr/bin/ldd'];

/** Whether this Node can switch node:sqlite off (the permission model does not reach it). */
export const sqliteSwitch = () => known('--experimental-sqlite');

/** Whether this Node has node:ffi (26), which calls native code; no process of Lootless's or of an app gets it. */
export const ffiSwitch = () => known('--experimental-ffi');

/**
 * The permission model compares paths as written: each as given and by its canonical name (on Windows a folder can also
 * be named in 8.3 form, C:\\PROGRA~1), so the process may use either.
 */
export const pathForms = (list) => [...new Set(list.flatMap((p) => {
  try {
    return [p, realpathSync.native(p)];
  } catch {
    return [p];
  }
}))];

/**
 * @param {object} needs  what the process needs; everything left out is refused
 * @param {string[]} [needs.read]   files and folders it reads
 * @param {string[]} [needs.write]  files and folders it writes, and reads back
 * @param {boolean} [needs.net]     sockets, pipes, and DNS. Only Node 26 can refuse them; 22 and 24 have no such option
 * @param {boolean} [needs.childProcess]
 * @param {boolean} [needs.worker]
 * @param {boolean} [needs.addons]
 * @param {boolean} [needs.codeGeneration]  eval and Function
 * @param {boolean} [needs.proto]   the __proto__ accessor
 * @param {boolean} [needs.sqlite]  node:sqlite, which reads and writes any file the user may
 * @param {boolean} [needs.webStorage]  the localStorage and sessionStorage globals, on by default from Node 26 (SQLite underneath)
 */
export function nodeFlags({ read = [], write = [], net = false, childProcess = false, worker = false, addons = false, codeGeneration = false, proto = false, sqlite = false, webStorage = false }) {
  const writes = pathForms(write);
  const reads = [...new Set([...pathForms(read), ...writes, ...(addons && process.platform === 'linux' ? PLATFORM_FILES : [])])];
  // Node reads * in these as "anything from here on"
  for (const p of [...reads, ...writes]) if (p.includes('*')) throw new Error(`[lootless] ${p}: Node's permission model takes * for a wildcard, so this path would open more than itself; rename it`);
  const flags = [
    '--permission',
    ...reads.map((p) => `--allow-fs-read=${p}`),
    ...writes.map((p) => `--allow-fs-write=${p}`),
    '--disable-sigusr1',
  ];
  if (net && known('--allow-net')) flags.push('--allow-net');
  if (childProcess) flags.push('--allow-child-process');
  if (worker) flags.push('--allow-worker');
  if (addons) flags.push('--allow-addons');
  if (!codeGeneration) flags.push('--disallow-code-generation-from-strings');
  if (!proto) flags.push('--disable-proto=delete'); // not throw: code of Node's own reads that name too
  if (!sqlite && sqliteSwitch()) flags.push('--no-experimental-sqlite');
  // the permission model refuses node:ffi as well; without the module, what looks for it finds that it is not there
  if (ffiSwitch()) flags.push('--no-experimental-ffi');
  // the global Worker of Node 26, off unless asked for (NODE_OPTIONS): it takes data: URLs, past the worker guard
  if (known('--experimental-web-worker')) flags.push('--no-experimental-web-worker');
  if (!webStorage && known('--experimental-webstorage')) flags.push('--no-experimental-webstorage');
  return flags;
}

/** What a policy (src/policy.js) grants the app, as needs. An app is a server: the network is its egress guard's. */
export const policyNeeds = (policy) => ({
  read: policy.read.map((r) => r.path),
  write: policy.write.map((w) => w.path),
  net: true,
  childProcess: Boolean(policy.childProcess),
  worker: Boolean(policy.worker),
  addons: policy.addons.length > 0,
  codeGeneration: Boolean(policy.codeGenerationEverywhere),
  proto: Boolean(policy.proto),
  sqlite: Boolean(policy.sqlite),
  webStorage: true,
});

/** NODE_OPTIONS split as Node splits it: on spaces (and nothing else), with "double quotes" grouping and \ escaping inside them. */
export function split(text) {
  const out = [];
  let cur = null;
  for (let k = 0; k < text.length; k++) {
    const c = text[k];
    if (c === '"') {
      cur ??= '';
      for (k++; k < text.length && text[k] !== '"'; k++) cur += text[k] === '\\' && k + 1 < text.length ? text[++k] : text[k];
    } else if (c === ' ') {
      if (cur !== null) out.push(cur);
      cur = null;
    } else cur = (cur ?? '') + c;
  }
  if (cur !== null) out.push(cur);
  return out;
}

const isPermission = (option) => /^--(permission|experimental-permission|allow-)/.test(option.replace(/^(--[^=]*)/, (n) => n.replace(/_/g, '-')));

/** execArgv without the options of the permission model, and without the paths that follow one as an argument of their own. */
export function withoutPermissions(execArgv) {
  const out = [];
  for (let i = 0; i < execArgv.length; i++) {
    if (!isPermission(execArgv[i])) out.push(execArgv[i]);
    else if (/^--allow[-_]fs[-_](read|write)$/.test(execArgv[i])) i++;
  }
  return out;
}

/** An option as it is written in NODE_OPTIONS. */
export const quote = (o) => (/[\s"\\]/.test(o) ? `"${o.replace(/(["\\])/g, '\\$1')}"` : o);

/**
 * Takes permission options out of env.NODE_OPTIONS, which would add to what nodeFlags() grants. As Node reads them:
 * quotes removed, and _ in an option's name the same as -. Returns whether there were any.
 */
export function dropPermissionOptions(env) {
  if (!env.NODE_OPTIONS) return false;
  const all = split(env.NODE_OPTIONS);
  const kept = all.filter((o) => !isPermission(o));
  if (kept.length) env.NODE_OPTIONS = kept.map(quote).join(' ');
  else delete env.NODE_OPTIONS;
  return kept.length !== all.length;
}
