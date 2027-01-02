// What NODE_OPTIONS loads, by full path: lootless-start only (src/node-flags.js loads in the app as well, this does not).
import { createRequire, registerHooks } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { quote, split } from './node-flags.js';

const LOADS = /^(-r|--require|--import|--loader|--experimental[-_]loader)(?:=(.*))?$/s;

let asked = 0;
/** The file an import of `name` from a module at parentURL would load, with the conditions of this process; or null. */
async function resolveImport(name, parentURL) {
  let url = null;
  const token = `lootless:resolve-${asked++}`; // another for each: Node keeps what a name resolved to
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== token) return next(specifier, context);
      ({ url } = next(name, { ...context, parentURL }));
      return { url: 'node:path', format: 'builtin', shortCircuit: true };
    },
  });
  try {
    // lootless-ignore dynamic-load: the hook above answers for it, with node:path
    await import(token);
  } catch {
    /* Node's own error, when the app starts */
  } finally {
    hooks.deregister();
  }
  return typeof url === 'string' && /^file:[^?#]*$/.test(url) ? url : null;
}

/**
 * Names what env.NODE_OPTIONS loads by its full path, as Node finds it from cwd. Node looks a name up from the current
 * folder, and again in every worker, when the app may have moved to another folder. With takeRequires, the --require
 * modules are taken out: returned as options, for the command line.
 */
export async function fixPreloads(env, cwd, { takeRequires = false } = {}) {
  if (!env.NODE_OPTIONS) return [];
  const all = split(env.NODE_OPTIONS);
  const parent = path.join(cwd, 'x.js');
  const out = [];
  const taken = [];
  let changed = false;
  for (let i = 0; i < all.length; i++) {
    const m = LOADS.exec(all[i]);
    if (!m || (m[2] === undefined && i + 1 >= all.length)) {
      out.push(all[i]);
      continue;
    }
    const name = m[2] ?? all[++i];
    const require = m[1] === '-r' || m[1] === '--require';
    let full = name;
    if (require) {
      try {
        full = createRequire(parent).resolve(name);
      } catch {} // Node's own error, when the app starts
    } else if (!/^[a-z][a-z0-9+.-]+:/i.test(name)) full = (await resolveImport(name, pathToFileURL(parent).href)) ?? name;
    if (require && takeRequires) taken.push(`--require=${full}`);
    else if (m[2] === undefined) out.push(m[1], full);
    else out.push(`${m[1]}=${full}`);
    changed ||= full !== name || (require && takeRequires);
  }
  if (changed) {
    if (out.length) env.NODE_OPTIONS = out.map(quote).join(' ');
    else delete env.NODE_OPTIONS;
  }
  return taken;
}
