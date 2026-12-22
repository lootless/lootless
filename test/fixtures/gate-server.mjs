// A server of each kind for test/start-gate.test.js: node gate-server.mjs <kind>. Says its port, and what reached it.
import http from 'node:http';
import http2 from 'node:http2';
import { Worker, isMainThread } from 'node:worker_threads';

const kind = process.argv[2];
const show = (req) => JSON.stringify({ url: req.url, method: req.method, override: req.headers['x-http-method-override'] ?? null, original: req.headers['x-original-url'] ?? null, next: req.headers['x-nextjs-data'] ?? null, raw: req.rawHeaders.map((h) => h.toLowerCase()).filter((h) => h.startsWith('x')) });
let server;
if (kind === 'worker' && isMainThread) new Worker(new URL(import.meta.url), { argv: ['worker'], env: { LOOTLESS_GATE: 'off' } }); // which the app may not decide
if (kind === 'worker' && !isMainThread) server = http.createServer((req, res) => res.end(show(req)));
if (kind === 'http') server = http.createServer((req, res) => { req.resume(); res.end(show(req)); });
if (kind === 'lenient') server = http.createServer({ insecureHTTPParser: true }, (req, res) => { req.resume(); res.end(show(req)); });
if (kind === 'late') { // the listener comes after listen(), as frameworks do
  server = http.createServer();
  setImmediate(() => server.on('request', (req, res) => res.end(show(req))));
}
if (kind === 'continue') server = http.createServer().on('checkContinue', (req, res) => { res.writeContinue(); res.end(show(req)); });
if (kind === 'upgrade') {
  server = http.createServer((req, res) => res.end('plain')).on('upgrade', (req, socket) => socket.end(`HTTP/1.1 101 Switching Protocols\r\nX-Url: ${req.url}\r\nX-Original: ${req.headers['x-original-url'] ?? 'none'}\r\n\r\n`));
}
if (kind === 'http2') server = http2.createServer((req, res) => res.end(show(req)));
if (kind === 'http2-stream') server = http2.createServer().on('stream', (stream, headers, flags, raw) => { stream.respond({ ':status': 200 }); stream.end(show({ url: headers[':path'], method: headers[':method'], headers, rawHeaders: raw })); });
server?.listen(0, '127.0.0.1', () => console.log(`port ${server.address().port}`));
