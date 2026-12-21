// Where an app's code lives, shared by bin/lootless-start (what the app may read) and src/hostcheck.js (what it must
// not be able to write).
import { leaves } from './paths.js';
import { existsSync as exists } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

// under the permission model, checking a path outside what the process may read throws instead of returning false
const existsSync = (p) => {
  try {
    return exists(p);
  } catch {
    return false;
  }
};

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];

/** The filesystem root or the home folder: never a project root (everything below would be in it). */
export const isTop = (dir) => dir === path.parse(dir).root || dir === homedir();

/**
 * The project of an entry file: the outermost folder above it that has a package.json together with node_modules or a
 * lockfile (a workspace root, where dependencies are hoisted), else the nearest folder with a package.json (a
 * dist/package.json that only sets "type" is not enough on its own), else the entry's folder. Never the home folder or
 * a filesystem root.
 */
export function projectRoot(file) {
  let nearest = null;
  let outermost = null;
  for (let dir = path.dirname(file); !isTop(dir); dir = path.dirname(dir)) {
    if (!existsSync(path.join(dir, 'package.json'))) continue;
    nearest ??= dir;
    if (existsSync(path.join(dir, 'node_modules')) || LOCKFILES.some((f) => existsSync(path.join(dir, f)))) outermost = dir;
  }
  return outermost ?? nearest ?? path.dirname(file);
}

/** The code an app runs: its project root, every node_modules between the entry and the root, the entry file. */
export function codePaths(file) {
  const root = projectRoot(file);
  const paths = new Set([root, file, path.join(root, 'package.json')]);
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    paths.add(path.join(dir, 'node_modules'));
    if (dir === root || path.dirname(dir) === dir || leaves(path.relative(root, dir))) break;
  }
  return [...paths].filter((p) => existsSync(p));
}
