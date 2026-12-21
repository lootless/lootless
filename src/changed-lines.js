// The lines a change touched, for `lootless-check --since <ref>`: which findings a pull request brings in.
//
// The change is the working tree against the merge base of <ref> and HEAD, as a pull request shows it: what the base
// branch did since the branch was made is not the pull request's. Every git call is an argument array, never a shell,
// with options that the repository's configuration and attributes cannot change (a .gitattributes in the pull request
// that marks *.js binary, or a diff driver, would otherwise hide every line). It fails closed: a file git lists as
// changed whose lines could not be read counts as changed in full, and a renamed file is new code (where it came from
// may never have been scanned).
import { leaves } from './paths.js';
import { execFileSync } from 'node:child_process';
import { realpathSync } from 'node:fs';
import path from 'node:path';

const HUNK = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;
const ESCAPES = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92 };
// the files lootless-check scans (bin/lootless-check.js: EXT), as pathspecs (* matches / in a pathspec)
const SCANNED = ['*.js', '*.mjs', '*.cjs', '*.ts', '*.mts', '*.cts', '*.jsx', '*.tsx', '*.mjsx', '*.cjsx', '*.mtsx', '*.ctsx'];
/** A file whose every line counts as changed. */
export const ALL = 'all';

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
 * The new-side lines of a `git diff -U0 --text` patch: Map(path → Set(line)). Read as git writes it: a file starts at
 * `diff --git`; its `+++` header is read only before its first hunk; a hunk is exactly as many lines as its header
 * says (so an added line that reads `++ i;`, which git prints as `+++ i;`, is a line, not a header). A line counts as
 * changed when it was added or rewritten, and the line after a deletion does too: deleting a line can change what
 * follows it (a removed `// lootless-ignore` comment uncovers the next line). A deleted file is left out.
 */
export function parseDiff(text) {
  const files = new Map();
  const rows = text.split('\n');
  let lines = null; // the current file's set, once its name is known
  let inHeader = false;
  for (let r = 0; r < rows.length; r++) {
    const row = rows[r];
    if (row.startsWith('diff --git ')) {
      inHeader = true;
      lines = null;
      continue;
    }
    if (inHeader && row.startsWith('+++ ')) {
      const name = row.slice(4).replace(/\t$/, '');
      lines = name === '/dev/null' ? null : new Set();
      if (lines) files.set(unquotePath(name).replace(/^b\//, ''), lines);
      continue;
    }
    const m = HUNK.exec(row);
    if (!m) continue;
    inHeader = false;
    const removed = m[1] === undefined ? 1 : Number(m[1]);
    const start = Number(m[2]);
    const added = m[3] === undefined ? 1 : Number(m[3]);
    // the hunk's own lines, skipped by count: whatever they say, they are content
    let body = removed + added;
    while (body > 0 && r + 1 < rows.length) {
      r++;
      if (!rows[r].startsWith('\\')) body--; // "\ No newline at end of file" is not a line of either side
    }
    if (!lines) continue;
    for (let l = start; l < start + added; l++) lines.add(l);
    if (removed) lines.add(added ? start + added : start + 1);
  }
  return files;
}

/**
 * What changed in the repository at dir since <ref>: { base, top, files, links, isNew(file, finding) }. base is the
 * merge base of ref and HEAD; files the changed, added, and untracked files (absolute paths, deleted ones left out);
 * links the paths (relative to top, with /) whose symbolic-link status the change made or changed. A finding is new
 * when a line it depends on changed (its span, or the declaration it was reached through, see checkSource), or when its
 * file is not tracked by git (a new file not yet added, or outside the repository).
 */
export function changedSince(dir, ref) {
  const git = (cwd, ...a) => execFileSync('git', ['-C', cwd, '-c', 'core.quotePath=false', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 256 * 2 ** 20 });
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
  // explicit options so neither the user's git config nor the repository's attributes change the format: --text (a
  // file marked binary or -diff, or holding a NUL, still shows its lines), no renames, no external diff or textconv
  const common = ['--no-color', '--no-ext-diff', '--no-textconv', '--no-relative', '--no-renames', '--text', '--ignore-submodules=none'];
  // the lines of the files lootless-check reads (a large binary elsewhere would only make the patch large)
  const patch = git(top, 'diff', '-U0', ...common, '--src-prefix=a/', '--dst-prefix=b/', base, '--', ...SCANNED);
  const changed = parseDiff(patch);
  // every file git lists as changed, from its raw listing (status and modes); one with no lines read counts in full
  const raw = git(top, 'diff', '--raw', '-z', ...common, base, '--').split('\0');
  const files = [];
  const links = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const meta = raw[i].replace(/^:/, '').split(' ');
    const rel = raw[i + 1];
    if (meta.length < 5) break;
    const [oldMode, newMode, , , status] = meta;
    if (oldMode === '120000' || newMode === '120000') links.push(rel);
    if (status === 'D') continue;
    files.push(path.join(top, rel));
    if (!changed.get(rel)?.size) changed.set(rel, ALL);
  }
  const tracked = new Set(git(top, 'ls-files', '-z').split('\0'));
  for (const rel of git(top, 'ls-files', '--others', '--exclude-standard', '-z').split('\0')) if (rel) files.push(path.join(top, rel));
  return {
    base,
    top,
    files,
    links,
    isNew(file, finding) {
      let rel;
      try {
        rel = path.relative(top, realpathSync.native(file));
      } catch {
        return true;
      }
      if (leaves(rel)) return true;
      rel = rel.split(path.sep).join('/');
      if (!tracked.has(rel)) return true;
      const lines = changed.get(rel);
      if (!lines) return false;
      if (lines === ALL) return true;
      const ranges = [finding.span ?? [finding.line, finding.line], ...(finding.binding ? [finding.binding] : [])];
      return ranges.some(([from, to]) => {
        for (let l = from; l <= to; l++) if (lines.has(l)) return true;
        return false;
      });
    },
  };
}
