// Reading and showing what a project says about itself. lootless-doctor and lootless-check look at projects that may be
// hostile (a pull request), in terminals and CI logs: a file is read only when it is a file, and of a sane size, and
// its text is shown so that it cannot act as anything but text.
import { closeSync, constants, fstatSync, openSync, readSync, readlinkSync, lstatSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { leaves } from './paths.js';

/**
 * Text from a file under review, for a terminal or a comment: control, invisible, and direction-changing characters
 * as \u{…}. An escape sequence could rewrite the line that says what the change allows, and an invisible or
 * direction-changing one could make it read as something else.
 */
export const visible = (text) => String(text).replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, (c) => `\\u{${c.charCodeAt(0).toString(16)}}`);

/** The same for text that is JSON: \uXXXX, so that it still parses as what it was. Line breaks between values stay. */
export const visibleJson = (json) => json.replace(/[\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

/**
 * A file's text. Not of a pipe or a device (which may never end, or never begin) and not above max bytes. O_NONBLOCK:
 * opening a FIFO nobody writes to waits otherwise, before there is anything to look at.
 */
export function readText(file, max) {
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw Object.assign(new Error('it is not a regular file'), { code: 'LOOTLESS_NOT_A_FILE' });
    if (st.size > max) throw Object.assign(new Error(`it is larger than ${Math.round(max / 2 ** 20)} MB`), { code: 'LOOTLESS_TOO_LARGE' });
    // to the size it had, not to its end: /proc files say 0 and go on
    const text = Buffer.alloc(st.size);
    let at = 0;
    while (at < text.length) {
      const n = readSync(fd, text, at, text.length - at, null);
      if (n === 0) break;
      at += n;
    }
    return text.toString('utf8', 0, at);
  } finally {
    closeSync(fd);
  }
}

/** Why JSON.parse refused a text, without the piece of it that V8 quotes: the file may be a link to another one. */
export const jsonProblem = (e) => {
  const at = /position \d+(?: \(line \d+ column \d+\))?/.exec(e.message)?.[0];
  return `${e.message.replace(/,?\s*(?:\.\.\.)?".*$/s, '').replace(/ in JSON at position.*$/s, '')}${at ? `, at ${at}` : ''}`;
};

/**
 * Whether reaching p from dir (which is trusted to be where it is) leaves for a network share: \\host\share as the
 * path or behind a link. Windows signs in to a share it looks at, so this is asked before anything looks.
 */
export function onOtherHost(p, dir) {
  if (process.platform !== 'win32') return false;
  const share = (x) => /^[\\/]{2}/.test(x);
  const here = path.parse(dir).root.toLowerCase();
  let current = path.resolve(dir, p);
  for (let links = 0; links < 40; links++) {
    const { root } = path.parse(current);
    if (share(root) && root.toLowerCase() !== here) return true;
    let at = root;
    let next = null;
    const parts = current.slice(root.length).split(/[\\/]/);
    for (let i = 0; i < parts.length && next === null; i++) {
      at = path.join(at, parts[i]);
      try {
        if (lstatSync(at).isSymbolicLink()) next = path.resolve(path.dirname(at), readlinkSync(at), ...parts.slice(i + 1));
      } catch {
        return false;
      }
    }
    if (next === null) return false;
    current = next;
  }
  return true; // links without end
}

/** Why a file of a project under review is not to be read (a link that leads out of root, say), or null. A file that is not there is no reason. */
export function notInProject(file, root) {
  if (onOtherHost(file, root)) return 'it is a link to another machine';
  try {
    lstatSync(file);
  } catch {
    return null;
  }
  try {
    const rel = path.relative(realpathSync.native(root), realpathSync.native(file));
    return leaves(rel) ? `it is a link out of the project (${root})` : null;
  } catch {
    return 'it is a link that leads nowhere';
  }
}
