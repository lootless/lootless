// Host checks: what the process can do on its machine, checked when a production app starts listening.
//
// Lootless limits what a bug in the app can reach; the machine decides what a bug in Node, V8, or a native addon can.
// These checks report the settings that turn such a bug into a full compromise: running as root, code the app can
// rewrite (a web shell that runs on the next start), a debugger anyone reaching its port can drive, and no permission
// model. They report; they do not refuse to start (containers commonly run as root by default, and the fix is
// deployment configuration). The hardened setup is deploy/docker/compose.yaml.
import { accessSync, constants, existsSync } from 'node:fs';
import path from 'node:path';

/** The folder holding the entry's package.json (the code a deployment ships), else the entry's folder. */
function codeRoot(entry) {
  let dir = path.dirname(entry);
  for (let up = dir; ; ) {
    if (existsSync(path.join(up, 'package.json'))) return up;
    const parent = path.dirname(up);
    if (parent === up) return dir;
    up = parent;
  }
}

function writable(target, permission) {
  // under the permission model, access() reports the file system, not what the process may do: ask the model first
  if (permission && typeof permission.has === 'function' && !permission.has('fs.write', target)) return false;
  try {
    accessSync(target, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Findings for this process: [{ check, level: 'warn' | 'info', message }]. Every input can be passed in (tests).
 */
export function hostChecks({
  entry = process.argv[1],
  execArgv = process.execArgv,
  nodeOptions = process.env.NODE_OPTIONS ?? '',
  getuid = typeof process.getuid === 'function' ? () => process.getuid() : null,
  permission = process.permission,
} = {}) {
  const findings = [];
  if (getuid && getuid() === 0) {
    findings.push({ check: 'root', level: 'warn', message: 'running as root: a code execution bug in Node or a native addon owns the whole container. Run as an unprivileged user (USER node in deploy/docker/Dockerfile).' });
  }
  if (entry) {
    const root = codeRoot(path.resolve(entry));
    const targets = [root, path.join(root, 'node_modules')].filter((t) => existsSync(t));
    const open = targets.filter((t) => writable(t, permission));
    if (open.length) {
      findings.push({ check: 'writable_code', level: 'warn', message: `the app can write its own code (${open.join(', ')}): a bug that writes files can plant code that runs on the next start. Make code read-only (owned by root, a read-only filesystem, or lootless-start without --allow-write there).` });
    }
  }
  const args = [...execArgv, ...nodeOptions.split(/\s+/)];
  if (args.some((a) => /^--inspect(-brk|-wait)?(=|$)/.test(a))) {
    findings.push({ check: 'inspector', level: 'warn', message: 'the inspector is enabled (--inspect): anyone who reaches its port runs code in the app. Never in production.' });
  }
  if (!permission) {
    findings.push({ check: 'permission_model', level: 'info', message: "not running under Node's permission model: start with lootless-start to refuse processes, native addons, and file access outside the project." });
  }
  return findings;
}
