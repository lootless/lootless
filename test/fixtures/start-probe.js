// Run by test/lockdown.test.js under bin/lootless-start: tries what the permission model and flags should refuse.
// argv: <outside file to read> <allowed dir to write>
import { readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';

const [outside, writable] = process.argv.slice(2);
const attempt = (f) => {
  try {
    f();
    return 'allowed';
  } catch (e) {
    return e.code ?? e.constructor.name;
  }
};
const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
console.log(JSON.stringify({
  shell: attempt(() => execFileSync(process.execPath, ['-e', '0'])),
  readOutside: attempt(() => readFileSync(outside)),
  readProject: attempt(() => readFileSync(path.join(here, 'start-probe.js'))),
  writeProject: attempt(() => writeFileSync(path.join(here, 'webshell.js'), 'x')),
  writeAllowed: attempt(() => writeFileSync(path.join(writable, 'upload.bin'), 'x')),
  readBackAllowed: attempt(() => readFileSync(path.join(writable, 'upload.bin'))),
  eval: attempt(() => eval('1')),
  newFunction: attempt(() => new Function('return 1')()),
  proto: '__proto__' in {} ? 'accessor' : 'no accessor',
  permission: typeof process.permission?.has === 'function' && process.permission.has('fs.write', path.join(here, 'x')) === false,
}));
