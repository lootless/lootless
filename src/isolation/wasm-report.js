// Wasm tier (app side): turn what a runner reports about a failed request into log lines a developer can act on.
//
// Inside the sandbox, stack frames read <handler>:line:col (a request) or <input>:line:col (loading the file at startup).
// Line numbers are those of the handler file; on line 1 the prelude shifts columns. With a source map (a bundle built
// with --sourcemap), locations are mapped back to the original files.
//
// Everything a runner reports is untrusted (a payload controls its error messages and console output): it is cut to
// size and stripped of control characters before it reaches the log, and locations are only rewritten, never followed.
import { readFileSync } from 'node:fs';
import { SourceMap } from 'node:module';
import path from 'node:path';
import { PRELUDE } from './wasm-engine.js';
import { sanitizeLogText } from './util.js';

const FRAME = /^\s*at (?:(.*?) \()?<(handler|input)>:(\d+):(\d+)\)?\s*$/;
const MAX_FRAMES = 8;

/** The source map named by the file's last sourceMappingURL comment: inline (data:) or a file path. Else null. */
function loadSourceMap(file, text) {
  const m = /\/\/[#@] sourceMappingURL=(\S+)\s*$/.exec(text.slice(-4096));
  if (!m) return null;
  try {
    const url = m[1];
    let json;
    if (url.startsWith('data:')) {
      const comma = url.indexOf(',');
      const data = url.slice(comma + 1);
      json = /;base64$/.test(url.slice(0, comma)) ? Buffer.from(data, 'base64').toString('utf8') : decodeURIComponent(data);
    } else if (!/^[a-z][a-z0-9+.-]*:/i.test(url)) {
      json = readFileSync(path.resolve(path.dirname(file), decodeURIComponent(url)), 'utf8');
    } else {
      return null; // http(s) and other schemes: never fetched
    }
    return new SourceMap(JSON.parse(json));
  } catch {
    return null; // a broken map must not stop the app; locations then refer to the bundle
  }
}

export function sourceReporter(file, text) {
  const lines = text.split('\n').length;
  const shown = path.relative(process.cwd(), file) || file;
  const map = loadSourceMap(file, text);
  const mapDir = path.dirname(file);

  function locate(kind, line, col) {
    if (line > lines) return null; // the wrapper's own code: not the developer's
    const c = kind === 'handler' && line === 1 ? col - PRELUDE.length : col;
    if (c < 1) return null; // inside the prelude
    if (map) {
      const o = map.findOrigin(line, c);
      if (o && o.fileName) {
        const original = /^[a-z][a-z0-9+.-]*:/i.test(o.fileName) && !o.fileName.startsWith('file:') ? o.fileName : path.relative(process.cwd(), path.resolve(mapDir, o.fileName.replace(/^file:\/\//, '')));
        return `${original}:${o.lineNumber}:${o.columnNumber}`;
      }
    }
    return `${shown}:${line}:${c}`;
  }

  /**
   * Error text (message, then QuickJS stack frames) → log lines: the message and the frames in the developer's code.
   * kind: 'handler' for a request, 'input' for loading the file; frames of the other kind are the wrapper's own.
   */
  function format(detail, kind = 'handler') {
    const text = sanitizeLogText(String(detail ?? '')).slice(0, 4000);
    // The message is everything before the first frame (a message may span lines: validation libraries print JSON)
    const all = text.split('\n');
    let i = all.findIndex((l) => /^\s*at /.test(l));
    if (i < 0) i = all.length;
    const message = all.slice(0, i).map((l) => l.trim()).filter(Boolean).join(' ');
    const out = [message.slice(0, 500) || 'error'];
    for (const raw of all.slice(i)) {
      if (out.length > MAX_FRAMES) break;
      const f = FRAME.exec(raw);
      if (!f || f[2] !== kind) continue; // native frames, the wrappers
      const where = locate(f[2], Number(f[3]), Number(f[4]));
      // with a source map the bundle's function names are usually minified: the mapped location says more
      const name = !map && f[1] && f[1] !== '<eval>' && f[1] !== '<anonymous>' ? f[1].slice(0, 100) : '';
      if (where) out.push(name ? `    at ${name} (${where})` : `    at ${where}`);
    }
    return out;
  }

  return { file: shown, format };
}

/** Log budget for one pool: console output and failure reports from sandboxes share it, so a payload cannot flood the log. */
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
  for (const l of logs.slice(0, 100)) if (typeof l === 'string') out.push(sanitizeLogText(l).slice(0, 1000).replace(/\n/g, ' | '));
  return out;
}
