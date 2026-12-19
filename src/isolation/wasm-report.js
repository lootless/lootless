// Wasm tier (app side): turn what a runner reports about a failed request into log lines a developer can act on.
//
// Inside the sandbox, stack frames read <handler>:line:col (the file as run for requests) or <input>:line:col (the file
// evaluated at startup to locate a load error). Line numbers are those of the file; on line 1 the prelude shifts
// columns. QuickJS counts columns in UTF-8 bytes; they are converted to characters. With a source map (a bundle built
// with --sourcemap), locations are mapped back to the original files.
//
// Everything a runner reports is untrusted (a payload controls its error messages and console output): it is cut to
// size and stripped of control characters before it reaches the log, and locations are only rewritten, never followed.
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { SourceMap } from 'node:module';
import path from 'node:path';
import { head } from './wasm-engine.js';
import { sanitizeLogText } from './util.js';

const FRAME = /^\s*at (?:(.*?) \()?<(handler|input)>:(\d+):(\d+)\)?\s*$/;
const MAX_FRAMES = 8;
const MAX_MAP_BYTES = 16 * 2 ** 20;
const SCHEME = /^[a-z][a-z0-9+.-]*:/i;

const inside = (dir, p) => p.startsWith(dir.endsWith(path.sep) ? dir : dir + path.sep);

/**
 * The source map named by the file's sourceMappingURL comment (on its last line): inline (data:), or a regular file in
 * the file's directory or below it. Anything else (other schemes, absolute or UNC paths, pipes, devices) is ignored.
 */
function loadSourceMap(file, text) {
  const at = text.lastIndexOf('sourceMappingURL=');
  if (at < 0 || text.slice(at).trimEnd().includes('\n')) return null;
  const m = /\/\/[#@] sourceMappingURL=(\S+)\s*$/.exec(text.slice(Math.max(0, at - 4)));
  if (!m) return null;
  try {
    const url = m[1];
    let json;
    if (url.startsWith('data:')) {
      const comma = url.indexOf(',');
      const data = url.slice(comma + 1);
      json = /;base64$/.test(url.slice(0, comma)) ? Buffer.from(data, 'base64').toString('utf8') : decodeURIComponent(data);
    } else if (!SCHEME.test(url)) {
      const rel = decodeURIComponent(url);
      const dir = path.dirname(file);
      if (path.isAbsolute(rel) || /^[\\/]{2}/.test(rel)) return null;
      const target = path.resolve(dir, rel);
      if (!inside(dir, target)) return null; // checked before touching the path (a UNC path would open a connection)
      const real = realpathSync(target);
      if (!inside(realpathSync(dir), real)) return null;
      const st = statSync(real);
      if (!st.isFile() || st.size > MAX_MAP_BYTES) return null;
      json = readFileSync(real, 'utf8');
    } else {
      return null; // http(s) and other schemes: never fetched
    }
    return new SourceMap(JSON.parse(json));
  } catch {
    return null; // a broken map must not stop the app; locations then refer to the bundle
  }
}

/** QuickJS column (1-based, UTF-8 bytes into the line) → 1-based column in UTF-16 code units, as editors and maps count. */
function charColumn(line, byteCol) {
  let bytes = 0;
  let i = 0;
  while (i < line.length && bytes < byteCol - 1) {
    const cp = line.codePointAt(i);
    bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    i += cp > 0xffff ? 2 : 1;
  }
  return i + 1;
}

export function sourceReporter(file, text) {
  const lines = text.split('\n');
  const shift = head(text).length;
  const shown = path.relative(process.cwd(), file) || file;
  const map = loadSourceMap(file, text);
  const mapDir = path.dirname(file);

  function locate(kind, line, byteCol) {
    if (line > lines.length) return null; // the wrapper's own code: not the developer's
    const b = kind === 'handler' && line === 1 ? byteCol - shift : byteCol;
    if (b < 1) return null; // inside the prelude
    const c = charColumn(lines[line - 1], b);
    if (map) {
      const o = map.findOrigin(line, c);
      if (o && o.fileName) {
        const original = SCHEME.test(o.fileName) && !o.fileName.startsWith('file:') ? o.fileName : path.relative(process.cwd(), path.resolve(mapDir, o.fileName.replace(/^file:\/\//, '')));
        return `${original.slice(0, 300)}:${o.lineNumber}:${o.columnNumber}`;
      }
    }
    return `${shown}:${line}:${c}`;
  }

  /**
   * Error text (message, then QuickJS stack frames) → log lines: the message and the frames in the developer's code.
   * kinds: which frames are the file's. For a request, <handler> (an <input> frame there is code the handler passed to
   * eval); for a load error located by the eval form, <input> (its <handler> frames are the eval wrapper's).
   */
  function format(detail, kinds = ['handler']) {
    const text = sanitizeLogText(String(detail ?? '').slice(0, 4000));
    // The message is everything before the first frame (a message may span lines: validation libraries print JSON)
    const all = text.split('\n');
    let i = all.findIndex((l) => /^\s*at /.test(l));
    if (i < 0) i = all.length;
    const message = all.slice(0, i).map((l) => l.trim()).filter(Boolean).join(' ');
    const out = [message.slice(0, 500) || 'error'];
    for (const raw of all.slice(i)) {
      if (out.length > MAX_FRAMES) break;
      const f = FRAME.exec(raw);
      if (!f || !kinds.includes(f[2])) continue; // native frames, the wrappers
      const where = locate(f[2], Number(f[3]), Number(f[4]));
      // with a source map the bundle's function names are usually minified: the mapped location says more
      const name = !map && f[1] && f[1] !== '<eval>' && f[1] !== '<anonymous>' ? f[1].slice(0, 100) : '';
      if (where) out.push(name ? `    at ${name} (${where})` : `    at ${where}`);
    }
    return out;
  }

  return { file: shown, format };
}

/** Log budget for one pool: sandbox and runner output share it, so a payload or a compromised runner cannot flood the log. */
export function logBudget(log, { bytesPerMinute = 64 * 1024 } = {}) {
  let window = 0;
  let left = 0;
  let noticed = false;
  return (lines) => {
    const now = Date.now();
    if (now - window >= 60_000) {
      window = now;
      left = bytesPerMinute;
      noticed = false;
    }
    for (const line of lines) {
      if (left <= 0) {
        if (!noticed) {
          noticed = true;
          log('[lootless] wasm: log limit reached; dropping sandbox output for up to 60s');
        }
        return;
      }
      left -= line.length;
      log(line);
    }
  };
}

/** Console lines reported by a runner: an array of strings, at most 100, each cut to 1000 characters. */
export function consoleLines(logs) {
  if (!Array.isArray(logs)) return [];
  const out = [];
  for (const l of logs.slice(0, 100)) if (typeof l === 'string') out.push(sanitizeLogText(l.slice(0, 1000)).replace(/\n/g, ' | '));
  return out;
}

/** Handler names reported by a runner: identifier-like strings only (others are dropped), at most 1000. */
export function handlerNames(names) {
  if (!Array.isArray(names)) return null;
  return names.slice(0, 1000).filter((n) => typeof n === 'string' && /^[\w$.-]{1,100}$/.test(n));
}

/** "a, b, c" for at most 20 names, then "and N more". */
export function summarize(names) {
  const shown = names.slice(0, 20).join(', ') || 'none';
  return names.length > 20 ? `${shown}, and ${names.length - 20} more` : shown;
}
