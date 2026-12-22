// Host checks: what the process can do on its machine, checked when a production app starts listening.
//
// Lootless limits what a bug in the app can reach; the machine decides what a bug in Node, V8, or a native addon can.
// These checks report the settings that turn such a bug into a full compromise: running as root, code the app can
// rewrite (a web shell that runs on the next start), a debugger anyone reaching its port can drive, no permission
// model, and a Node with known vulnerabilities. They report; they do not refuse to start (containers commonly run as root by default, and the fix is
// deployment configuration). The hardened setup is deploy/docker/compose.yaml.
import { accessSync, constants } from 'node:fs';
import path from 'node:path';
import { codePaths } from './project.js';
import { appPolicy } from './policy.js';
import { nodeMessages } from './node-version.js';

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

/** Node flags from execArgv and NODE_OPTIONS (whose values may be quoted: "--inspect=0.0.0.0:9229"). */
function nodeFlags(execArgv, nodeOptions) {
  const fromEnv = String(nodeOptions).match(/"[^"]*"|'[^']*'|\S+/g) ?? [];
  return [...execArgv, ...fromEnv.map((t) => t.replace(/^(["'])(.*)\1$/, '$2'))];
}

function inspectorActive() {
  try {
    return Boolean(process.getBuiltinModule?.('inspector')?.url());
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
  inspector = inspectorActive(),
  platform = process.platform,
  version = process.versions.node,
  advisories = appPolicy()?.nodeAdvisories,
} = {}) {
  const findings = [];
  if (advisories?.mode !== 'off') {
    const { vulnerable, ended } = nodeMessages({ version, platform, except: advisories?.except });
    for (const message of [vulnerable, ended]) if (message) findings.push({ check: 'node_version', level: 'warn', message });
  }
  const flags = nodeFlags(execArgv, nodeOptions);
  if (getuid && getuid() === 0) {
    findings.push({ check: 'root', level: 'warn', message: 'running as root: a code execution bug in Node or a native addon owns the whole container. Run as an unprivileged user (USER node in deploy/docker/Dockerfile).' });
  }
  if (entry) {
    const open = codePaths(path.resolve(entry)).filter((p) => writable(p, permission));
    if (open.length) {
      findings.push({ check: 'writable_code', level: 'warn', message: `the app can write its own code (${open.join(', ')}): a bug that writes files can plant code that runs on the next start. Make code read-only (owned by root, a read-only filesystem, or lootless-start without --allow-write there).` });
    }
  }
  if (inspector || flags.some((a) => /^--inspect(-brk|-wait)?(=|$)/.test(a))) {
    findings.push({ check: 'inspector', level: 'warn', message: 'the inspector is enabled: anyone who reaches its port runs code in the app. Never in production.' });
  } else if (platform !== 'win32' && !flags.includes('--disable-sigusr1')) {
    findings.push({ check: 'sigusr1', level: 'info', message: 'SIGUSR1 can start the inspector: start with lootless-start (or node --disable-sigusr1).' });
  }
  if (!permission) {
    findings.push({ check: 'permission_model', level: 'info', message: "not running under Node's permission model: start with lootless-start to refuse processes, native addons, and file access outside the project." });
  }
  return findings;
}
