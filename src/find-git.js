// The git to run, as an absolute path. A bare name is looked up by the system, and Windows looks in the current folder
// first: in a checked-out pull request, that is a git.exe the pull request brought. Only absolute folders of PATH are
// searched, and none inside the repository being checked (or the current folder's).
import { execFileSync } from 'node:child_process';
import { existsSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { leaves } from './paths.js';

/** The outermost folder around dir that holds a .git, or dir. */
function repositoryOf(dir) {
  let top = path.resolve(dir);
  for (let d = top; ; d = path.dirname(d)) {
    if (existsSync(path.join(d, '.git'))) top = d;
    if (path.dirname(d) === d) return realpathSync.native(top);
  }
}

export function findGit(dir, env = process.env) {
  const windows = process.platform === 'win32';
  const inside = [repositoryOf(dir), repositoryOf(process.cwd())];
  const PATH = Object.entries(env).find(([k]) => (windows ? k.toUpperCase() : k) === 'PATH')?.[1] ?? '';
  for (const entry of PATH.split(path.delimiter)) {
    const folder = windows ? entry.replace(/^"(.*)"$/, '$1') : entry;
    if (!path.isAbsolute(folder)) continue; // '', '.', 'tools'
    let file;
    try {
      const named = path.join(folder, windows ? 'git.exe' : 'git');
      if (!statSync(named).isFile()) continue;
      file = realpathSync.native(named);
      const places = [file, path.join(realpathSync.native(folder), path.basename(named))];
      if (places.some((p) => inside.some((top) => !leaves(path.relative(top, p))))) continue;
    } catch {
      continue;
    }
    return file;
  }
  throw new Error('git was not found in PATH (a git inside the repository is not used)');
}

/**
 * Runs git in a folder: (args, options) → its output as text. Git takes a folder that merely looks like a repository
 * (HEAD, objects/, refs/, and a config, all ordinary files a pull request can add) for one, and its config names
 * commands to run: such a folder is refused, by git (safe.bareRepository, since 2.38) and here, where an older git
 * would use it.
 */
export function gitIn(dir) {
  const file = findGit(dir);
  const SAFE = ['-c', 'safe.bareRepository=explicit', '-c', 'core.fsmonitor=false'];
  const run = (args, { maxBuffer = 256 * 2 ** 20 } = {}) => execFileSync(file, [...SAFE, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer, env: { ...process.env, NoDefaultCurrentDirectoryInExePath: '1' } });
  const here = realpathSync.native(dir);
  let used;
  try {
    used = realpathSync.native(run(['-C', here, 'rev-parse', '--absolute-git-dir']).trim());
  } catch (e) {
    // git's own words say which of the two it is; the caller knows what it asked for
    if (/safe\.bareRepository/i.test(String(e.stderr))) throw new Error(`${dir} is in a folder made to look like a git repository of its own (it holds HEAD, objects, and refs): its git configuration is not used`);
    return run;
  }
  if (!leaves(path.relative(used, here))) throw new Error(`${dir} is in a folder made to look like a git repository of its own (${used}): its git configuration is not used`);
  return run;
}
