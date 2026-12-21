// The server test/disconnects.test.js breaks connections to: the app (argv: app) or Shield (argv: shield), in a
// process of its own, watched from inside. A second, plain server answers what it has left open: /state.
import fs from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';

const mode = process.argv[2];
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const problems = [];
process.on('uncaughtException', (e) => problems.push(`uncaught: ${e?.stack ?? e}`));
process.on('unhandledRejection', (e) => problems.push(`unhandled: ${e?.stack ?? e}`));
process.on('warning', (w) => problems.push(`warning: ${w.message}`));

// descriptors of files, as createReadStream opens and closes them
let files = 0;
const { open, close } = fs;
fs.open = (...a) => {
  const cb = a.pop();
  return open(...a, (e, fd) => {
    if (!e) files++;
    cb(e, fd);
  });
};
fs.close = (fd, cb) => {
  files--;
  return close(fd, cb);
};

// requests the framework has not finished with
let running = 0;
const counted = (handle) => async (req, res) => {
  running++;
  try {
    return await handle(req, res);
  } finally {
    running--;
  }
};
const big = 'x'.repeat(3 * 2 ** 20);
let server;
let upstream = null;

if (mode === 'app') {
  const { App, createApp, s, html, HttpError } = await import('../../../src/index.js');
  const { createIsolation } = await import('../../../src/isolation/index.js');
  App.prototype.handle = (function (handle) {
    return function (req, res) {
      return counted((q, r) => handle.call(this, q, r))(req, res);
    };
  })(App.prototype.handle);
  const iso = createIsolation({ env: 'test' });
  const pool = iso.pool({ module: new URL('./handlers.js', import.meta.url), size: 1, log() {} });
  const app = createApp({
    secret: 'x'.repeat(48),
    allowedHosts: ['app.test'],
    env: 'test',
    rateLimit: { max: 1e9, store: { increment: async (k, w) => { await wait(3); return { count: 1, resetMs: w }; } } },
    secrets: { values: ['a-secret-that-is-never-sent-0123456789'], block: true },
    authenticate: () => ({ id: 'u' }),
    logger: { info() {}, warn() {}, error: (...a) => problems.push(`logged: ${a.map((x) => x?.stack ?? JSON.stringify(x)).join(' ')}`) },
    onSecurityEvent() {},
  });
  app.get('/json', { public: true }, () => ({ ok: true }));
  app.get('/slow', { public: true }, async () => { await wait(40); return { ok: true }; });
  app.get('/big', { public: true }, () => ({ big: big.slice(0, 2 ** 20) }));
  app.get('/html', { public: true }, () => html`<p>ok</p>`);
  app.get('/nothing', { public: true }, () => undefined);
  app.get('/redirect', { public: true }, (ctx) => ctx.redirect('/json'));
  app.get('/refused', { public: true }, async () => { await wait(5); throw new HttpError(418, 'no'); });
  app.get('/written', { public: true }, async (ctx) => {
    for (let i = 0; i < 5; i++) {
      ctx.res.write(big.slice(0, 2 ** 18));
      await wait(4);
    }
    ctx.res.end('done');
  });
  app.post('/body', { public: true, csrf: false, body: { text: s.string({ max: 200_000 }) }, bodyLimit: 2 ** 18 }, (ctx) => ({ n: ctx.body.text.length }));
  app.post('/upload', { public: true, csrf: false, upload: { types: ['image/png'], maxFiles: 1, maxFileBytes: 2 ** 18 } }, () => ({ ok: true }));
  app.get('/isolated', { isolate: { pool, handler: 'quick', ops: [] } });
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'lootless-disconnects-'));
  process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'big.txt'), big);
  fs.writeFileSync(path.join(dir, 'small.txt'), 'small');
  app.static('/files', dir);
  server = await app.listen(0);
} else {
  const { createShield } = await import('../../../src/shield.js');
  upstream = http.createServer((req, res) => {
    res.on('error', () => {});
    const url = req.url;
    if (url === '/early') { // answers before it has read the request
      res.writeHead(401).end('no');
      return;
    }
    req.resume();
    req.on('end', async () => {
      if (url === '/slow') await wait(40);
      if (url === '/broken') return req.socket.destroy();
      if (url === '/half') { // stops in the middle of its answer
        res.writeHead(200, { 'content-length': 1000 });
        res.write('x');
        await wait(10);
        return res.destroy();
      }
      if (url === '/500') res.statusCode = 500;
      if (url === '/parts') {
        for (let i = 0; i < 5; i++) {
          res.write(big.slice(0, 2 ** 18));
          await wait(4);
        }
        return res.end();
      }
      res.end(url === '/big' ? big : 'ok');
    });
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const shield = createShield({
    upstream: `http://127.0.0.1:${upstream.address().port}`,
    env: 'test',
    allowedHosts: ['app.test'],
    csrf: false,
    lockdown: false,
    limits: { body: 2 ** 18 },
    rateLimit: { max: 1e9, store: { increment: async (k, w) => { await wait(3); return { count: 1, resetMs: w }; } } },
    onEvent: (e) => { if (e.type === 'shield_error') problems.push(`shield_error: ${e.detail}`); },
  });
  shield.handle = counted(shield.handle);
  server = await shield.listen(0);
}

const connections = () => new Promise((r) => server.getConnections((e, n) => r(n)));
const control = http.createServer(async (req, res) => {
  const open = await connections();
  res.end(JSON.stringify({ files, running, connections: open, problems: [...new Set(problems.splice(0))] })); // problems: since the last time
});
await new Promise((r) => control.listen(0, '127.0.0.1', r));
process.on('disconnect', () => process.exit(0));
process.send({ port: server.address().port, control: control.address().port });
