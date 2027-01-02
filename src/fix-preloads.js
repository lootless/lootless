// What NODE_OPTIONS loads, by full path: lootless-start only (src/node-flags.js loads in the app as well, this does not).
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { quote, split } from './node-flags.js';

const LOADS = /^(-r|--require|--import|--loader|--experimental[-_]loader)(?:=(.*))?$/s;

/**
 * Names what env.NODE_OPTIONS loads by its full path. Node looks a name up from the current folder, and again in every
 * worker, when the app may have moved to another folder. --require: as Node finds it from cwd; --import and --loader:
 * relative paths (a package's name stays, src/worker-start.cjs refuses one found in a folder the app may write).
 */
export function fixPreloads(env, cwd) {
  if (!env.NODE_OPTIONS) return;
  const all = split(env.NODE_OPTIONS);
  const from = createRequire(path.join(cwd, 'x.js'));
  const fixed = (option, name) => {
    if (option === '-r' || option === '--require') {
      try {
        return from.resolve(name);
      } catch {
        return name; // Node's own error, when the app starts
      }
    }
    return /^\.\.?\//.test(name) ? new URL(name, pathToFileURL(path.join(cwd, 'x.js'))).href : name;
  };
  let changed = false;
  for (let i = 0; i < all.length; i++) {
    const m = LOADS.exec(all[i]);
    if (!m || (m[2] === undefined && i + 1 >= all.length)) continue;
    const at = m[2] === undefined ? i + 1 : i;
    const given = m[2] ?? all[at];
    const now = fixed(m[1], given);
    if (now !== given) {
      all[at] = m[2] === undefined ? now : `${m[1]}=${now}`;
      changed = true;
    }
    i = at;
  }
  if (changed) env.NODE_OPTIONS = all.map(quote).join(' ');
}
