#!/usr/bin/env node
// lootless-doctor: whether this Node, this machine, and the project's Lootless files are fit to start the app with
// (src/doctor.js). It runs none of the app's code and changes nothing.
//
//   lootless-doctor [--json] [--strict] [--connect] [--sandbox-host <socket>] [app.js | folder]   (default: the current directory)
//
//   --connect                open a connection to each destination of allow.egress that names a host and a port, through
//                            the policy's own guard, and close it. Without it nothing leaves this machine
//   --sandbox-host <socket>  ask the sandbox host at this socket whether it is one
//   --strict                 warnings fail too
//   --json                   { project, entry, policy, findings: [{ check, level, message }] }
//
// Exit codes: 0 nothing that fails, 1 at least one failure (or, with --strict, warning), 2 wrong options.
import { existsSync } from 'node:fs';
import { examine } from '../src/doctor.js';
import { visible, visibleJson } from '../src/project-file.js';

const usage = (why) => {
  process.stderr.write(`[lootless-doctor] ${why}\nusage: lootless-doctor [--json] [--strict] [--connect] [--sandbox-host <socket>] [app.js | folder]\n`);
  process.exit(2);
};
const args = process.argv.slice(2);
let json = false;
let strict = false;
let connect = false;
let sandboxHost = null;
let target = null;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--json') json = true;
  else if (a === '--strict') strict = true;
  else if (a === '--connect') connect = true;
  else if (a === '--sandbox-host') {
    sandboxHost = args[++i];
    if (!sandboxHost || sandboxHost.startsWith('--')) usage('--sandbox-host needs the path of a socket');
  } else if (a.startsWith('--')) usage(`unknown option ${a}`);
  else if (target !== null) usage('one app or folder at a time');
  else target = a;
}
target ??= '.';
if (!existsSync(target)) usage(`${visible(target)} does not exist`);

const report = await examine({ target, connect, sandboxHost });
const count = (level) => report.findings.filter((f) => f.level === level).length;
const failed = count('fail') > 0 || (strict && count('warn') > 0);
if (json) process.stdout.write(`${visibleJson(JSON.stringify(report, null, 2))}\n`);
else {
  process.stdout.write(`[lootless-doctor] ${visible(report.project)}\n`);
  const worst = ['fail', 'warn', 'info', 'ok'].flatMap((l) => report.findings.filter((f) => f.level === l));
  for (const { check, level, message } of worst) {
    const [first, ...rest] = message.split('\n').map(visible);
    process.stdout.write(`  ${level.padEnd(4)}  ${check}: ${first}\n${rest.map((l) => `        ${l.trimStart().startsWith('fix:') || l.trimStart().startsWith('see:') ? l.trimStart() : l}\n`).join('')}`);
  }
  process.stdout.write(`[lootless-doctor] ${count('fail')} failed, ${count('warn')} to look at, ${count('info')} to know\n`);
}
process.exit(failed ? 1 : 0);
