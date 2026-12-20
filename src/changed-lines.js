// The lines a change touched, for `lootless-check --since <ref>`: which findings a pull request brings in.
//
// The change is the working tree against the merge base of <ref> and HEAD, as a pull request shows it: what the base
// branch did since the branch was made is not the pull request's. Every git call is an argument array, never a shell.
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import path from 'node:path';

const HUNK = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;
const ESCAPES = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92 };

/** A path as git writes it in a diff header: as is, or in double quotes with C escapes (octal bytes of UTF-8). */
export function unquotePath(text) {
  if (!text.startsWith('"')) return text;
  const bytes = [];
  for (let i = 1; i < text.length - 1; i++) {
    const c = text[i];
    if (c !== '\\') {
      bytes.push(...Buffer.from(c, 'utf8'));
      continue;
    }
    const e = text[++i];
    if (/[0-7]/.test(e)) {
      bytes.push(parseInt(text.slice(i, i + 3), 8));
      i += 2;
    } else bytes.push(ESCAPES[e] ?? e.charCodeAt(0));
  }
  return Buffer.from(bytes).toString('utf8');
}

/**
 * The new-side lines of a `git diff -U0` patch: Map(path → Set(line)). A line counts as changed when it was added or
 * rewritten, and the line after a deletion does too: deleting a line can change what follows it (a removed
 * `// lootless-ignore` comment uncovers the next line). A deleted file has no new side and is left out.
 */
export function parseDiff(text) {
  const files = new Map();
  let lines = null;
  for (const row of text.split('\n')) {
    if (row.startsWith('+++ ')) {
      const name = row.slice(4).replace(/\t$/, '');
      lines = name === '/dev/null' ? null : new Set();
      if (lines) files.set(unquotePath(name).replace(/^b\//, ''), lines);
      continue;
    }
    const m = lines && HUNK.exec(row);
    if (!m) continue;
    const removed = m[1] === undefined ? 1 : Number(m[1]);
    const start = Number(m[2]);
    const added = m[3] === undefined ? 1 : Number(m[3]);
    for (let l = start; l < start + added; l++) lines.add(l);
    if (removed) lines.add(added ? start + added : start + 1);
  }
  return files;
}

/**
 * What changed in the repository at dir since <ref>: { base, top, isNew(file, finding) }. base is the merge base of
 * ref and HEAD. A finding is new when a line it depends on changed (its span, or the declaration it was reached through,
 * see checkSource), or when its file is not tracked by git (a new file not yet added, or outside the repository).
 */
export function changedSince(dir, ref) {
  const git = (cwd, ...a) => execFileSync('git', ['-C', cwd, ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 256 * 2 ** 20 });
  try {
    git(dir, 'rev-parse', '--verify', '--quiet', `${ref}^{commit}`);
  } catch {
    throw new Error(`not a commit in the repository at ${dir} (in CI, fetch it: git fetch origin main, or checkout with fetch-depth: 0)`);
  }
  let base;
  try {
    base = git(dir, 'merge-base', ref, 'HEAD').trim();
  } catch {
    throw new Error(`no common history with HEAD (a shallow clone? checkout with fetch-depth: 0)`);
  }
  const top = realpathSync.native(git(dir, 'rev-parse', '--show-toplevel').trim());
  // explicit options so the user's git config cannot change the format: prefixes, renames, external diff tools, colors
  const patch = git(top, '-c', 'core.quotePath=false', 'diff', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--no-relative', '--find-renames', '--src-prefix=a/', '--dst-prefix=b/', base, '--');
  const changed = parseDiff(patch);
  const tracked = new Set(git(top, 'ls-files', '-z').split('\0'));
  return {
    base,
    top,
    isNew(file, finding) {
      let rel;
      try {
        rel = path.relative(top, realpathSync.native(file));
      } catch {
        return true;
      }
      if (rel.startsWith('..') || path.isAbsolute(rel)) return true;
      rel = rel.split(path.sep).join('/');
      if (!tracked.has(rel)) return true;
      const lines = changed.get(rel);
      if (!lines) return false;
      const ranges = [finding.span ?? [finding.line, finding.line], ...(finding.binding ? [finding.binding] : [])];
      return ranges.some(([from, to]) => {
        for (let l = from; l <= to; l++) if (lines.has(l)) return true;
        return false;
      });
    },
  };
}
