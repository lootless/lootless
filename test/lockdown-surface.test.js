// Lockdown surface audit: strict lockdown refuses by a deny list (src/lockdown.js: DENIED_MODULES, denyNative, the
// hooks and the inspector), so an API Node adds is allowed until someone looks at it. The APIs a plain Node process
// exposes (built-in modules and their exports, process, globals) are compared with a reviewed snapshot per Node major
// version and platform; a new one fails this test until it is reviewed: add it to the deny list if it loads code,
// starts processes or threads, reaches native code, or opens a debugger, then update the snapshot with
// `LOOTLESS_UPDATE_SURFACE=1 node --test test/lockdown-surface.test.js` and review the diff.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const COLLECT = `
  const keys = (o) => [...new Set([...Object.getOwnPropertyNames(o), ...Object.getOwnPropertyNames(Object.getPrototypeOf(o) ?? {})])].sort();
  const mod = process.getBuiltinModule('node:module');
  const out = { process: keys(process), globals: Object.getOwnPropertyNames(globalThis).sort(), modules: {} };
  for (const name of mod.builtinModules) {
    const id = name.startsWith('node:') ? name : 'node:' + name;
    try { out.modules[id] = Object.keys(process.getBuiltinModule(id) ?? {}).sort(); } catch (e) { out.modules[id] = 'UNAVAILABLE:' + (e.code ?? 'error'); }
  }
  process.stdout.write(JSON.stringify(out));
`;

test('[lockdown] surface audit: no unreviewed Node API next to strict lockdown\'s deny list', () => {
  const r = spawnSync(process.execPath, ['-e', COLLECT], { encoding: 'utf8', maxBuffer: 64 * 2 ** 20 });
  assert.equal(r.status, 0, r.stderr);
  const surface = JSON.parse(r.stdout);
  const major = process.versions.node.split('.')[0];
  const dir = fileURLToPath(new URL('./fixtures/lockdown-surface/', import.meta.url));
  const file = path.join(dir, `node-v${major}-${process.platform}.json`);
  if (process.env.LOOTLESS_UPDATE_SURFACE === '1') {
    // merged with what is there: one file covers every minor version of a major that CI runs
    const before = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : { process: [], globals: [], modules: {} };
    const union = (a, b) => [...new Set([...(Array.isArray(a) ? a : []), ...(Array.isArray(b) ? b : [])])].sort();
    const modules = { ...before.modules };
    for (const [m, ks] of Object.entries(surface.modules)) modules[m] = Array.isArray(ks) ? union(before.modules[m], ks) : (before.modules[m] ?? ks);
    const merged = { process: union(before.process, surface.process), globals: union(before.globals, surface.globals), modules: Object.fromEntries(Object.entries(modules).sort()) };
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, `${JSON.stringify(merged, null, 2)}\n`);
    return;
  }
  assert.ok(existsSync(file), `No reviewed lockdown surface for Node ${major} on ${process.platform}: review it, then LOOTLESS_UPDATE_SURFACE=1 node --test test/lockdown-surface.test.js`);
  const reviewed = JSON.parse(readFileSync(file, 'utf8'));
  const added = [];
  for (const k of surface.process) if (!reviewed.process.includes(k)) added.push(`process.${k}`);
  for (const k of surface.globals) if (!reviewed.globals.includes(k)) added.push(`globalThis.${k}`);
  for (const [m, ks] of Object.entries(surface.modules)) {
    const prev = reviewed.modules[m];
    if (prev === undefined) added.push(`${m} (new module)`);
    else if (Array.isArray(ks)) for (const k of ks) if (!Array.isArray(prev) || !prev.includes(k)) added.push(`${m}.${k}`);
  }
  assert.deepEqual(added, [], `Node APIs not reviewed against strict lockdown's deny list (src/lockdown.js): ${added.join(', ')}`);
});
