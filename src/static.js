import { createReadStream } from 'node:fs';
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
// SVG는 스크립트를 담을 수 있으므로 기본 목록에서 제외.

const WIN_RESERVED = /^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$/i;
const BAD_CHARS = /[\\:*?"<>|\x00-\x1f]/;

export async function serveStatic(ctx, root, segments) {
  // 숨김 파일(.env, .git 등), 윈도우 예약어/ADS(:), 역슬래시 모두 거부
  for (const seg of segments) {
    if (!seg || seg.startsWith('.') || BAD_CHARS.test(seg) || WIN_RESERVED.test(seg)) throw new HttpError(404);
  }
  const full = path.resolve(root, ...segments);
  if (!full.startsWith(root + path.sep)) throw new HttpError(404);

  let real;
  let info;
  try {
    // 심볼릭 링크로 루트를 탈출하는 경우도 차단
    const realRoot = await realpath(root);
    real = await realpath(full);
    if (!real.startsWith(realRoot + path.sep)) throw new Error('escape');
    info = await stat(real);
  } catch {
    throw new HttpError(404);
  }
  if (!info.isFile()) throw new HttpError(404);

  const type = MIME[path.extname(real).toLowerCase()];
  const { res } = ctx;
  res.statusCode = 200;
  res.setHeader('Content-Type', type ?? 'application/octet-stream');
  if (!type) res.setHeader('Content-Disposition', 'attachment');
  res.setHeader('Content-Length', info.size);
  res.setHeader('Cache-Control', 'public, max-age=3600');

  await new Promise((resolve, reject) => {
    const stream = createReadStream(real);
    stream.on('error', reject);
    res.on('finish', resolve);
    res.on('close', resolve);
    stream.pipe(res);
  });
}
