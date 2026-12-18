import http from 'node:http';
import { createApp } from '../src/index.js';

export const HOST = 'app.test';
export const SECRET = 'x'.repeat(48);
export const silent = { warn() {}, error() {} };

export async function start(configure, options = {}) {
  const app = createApp({ secret: SECRET, allowedHosts: [HOST], logger: silent, env: 'production', ...options });
  configure(app);
  const server = await app.listen(0);
  const port = server.address().port;
  return {
    app,
    port,
    close: () => new Promise((r) => server.close(r)),
    /** Low-level request with fully controllable headers (including Host) */
    request(method, path, { headers = {}, body } = {}) {
      return new Promise((resolve, reject) => {
        const payload = body === undefined ? undefined : Buffer.isBuffer(body) || typeof body === 'string' ? body : JSON.stringify(body);
        const h = { host: HOST, ...headers };
        if (payload !== undefined) {
          h['content-type'] ??= 'application/json';
          h['content-length'] = Buffer.byteLength(payload);
        }
        const req = http.request({ host: '127.0.0.1', port, method, path, headers: h }, (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            let json;
            try { json = JSON.parse(text); } catch { /* not json */ }
            resolve({ status: res.statusCode, headers: res.headers, text, json });
          });
        });
        req.on('error', reject);
        if (payload !== undefined) req.write(payload);
        req.end();
      });
    },
  };
}

/** Build a Cookie request header from a Set-Cookie response */
export function cookieHeader(res) {
  return [].concat(res.headers['set-cookie'] ?? []).map((c) => c.split(';')[0]).join('; ');
}
