import { pipeline } from 'node:stream/promises';
import { createReadStream } from 'node:fs';
import { onSocketClose } from './socket-close.js';
import { realpath, stat } from 'node:fs/promises';
import path from 'node:path';
import { HttpError } from './errors.js';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};
// SVG can contain scripts, so it is excluded from the default list.

const WIN_RESERVED = /^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i;
const BAD_CHARS = /[\\:*?"<>|\x00-\x1f]/;
// Windows also resolves 8.3 short names (ENV~1 -> .env) and strips trailing dots and spaces
const WIN_ALIAS = /~|[. ]$/;
const hidden = (seg) => seg.startsWith('.');

export async function serveStatic(ctx, root, segments) {
  // Reject hidden files (.env, .git, etc.), Windows reserved names/ADS (:), and backslashes
  for (const seg of segments) {
    if (!seg || hidden(seg) || BAD_CHARS.test(seg) || WIN_RESERVED.test(seg) || (process.platform === 'win32' && WIN_ALIAS.test(seg))) throw new HttpError(404);
  }
  const full = path.resolve(root, ...segments);
  if (!full.startsWith(root + path.sep)) throw new HttpError(404);

  let real;
  let info;
  try {
    // Also block escaping the root via symlinks
    const realRoot = await realpath(root);
    real = await realpath(full);
    if (!real.startsWith(realRoot + path.sep)) throw new Error('escape');
    // Check the resolved path too: the URL may name a file by an alias (8.3 short name, symlink) of a hidden one
    if (path.relative(realRoot, real).split(path.sep).some(hidden)) throw new Error('hidden');
    info = await stat(real);
  } catch {
    throw new HttpError(404);
  }
  if (!info.isFile()) throw new HttpError(404);

  // Open before answering: a file that cannot be read (permissions, deleted after stat) is a 404, not a dropped connection
  let stream = null;
  if (ctx.method !== 'HEAD') {
    // no further than the size announced: a file that grows meanwhile (a log) would send more than its Content-Length,
    // which the next reader of the connection takes for the start of another response
    stream = createReadStream(real, { end: Math.max(0, info.size - 1) });
    try {
      await new Promise((resolve, reject) => {
        stream.once('open', resolve);
        stream.once('error', reject);
      });
    } catch {
      stream.destroy();
      throw new HttpError(404);
    }
  }

  const type = MIME[path.extname(real).toLowerCase()];
  const { res } = ctx;
  res.statusCode = 200;
  res.setHeader('Content-Type', type ?? 'application/octet-stream');
  if (!type) res.setHeader('Content-Disposition', 'attachment');
  res.setHeader('Content-Length', info.size);
  res.setHeader('Cache-Control', 'public, max-age=3600');

  if (!stream || info.size === 0) {
    stream?.destroy();
    res.end();
    return;
  }
  // pipeline closes the file when the client goes away (pipe left one descriptor open per aborted download)
  let unwatch;
  const left = new Promise((_, reject) => {
    unwatch = onSocketClose(ctx.req.socket, () => {
      stream.destroy();
      reject(new Error('the client left'));
    });
  });
  try {
    await Promise.race([pipeline(stream, res, { end: false }), left]);
    if (stream.bytesRead < info.size) res.destroy(); // it shrank: cut the response short, do not leave the client waiting
    else res.end();
  } catch (e) {
    // a client that left while the file was being opened: pipeline refuses the closed response, and leaves the file open
    stream.destroy();
    if (!res.headersSent) throw e;
    res.destroy();
  } finally {
    unwatch();
  }
}
