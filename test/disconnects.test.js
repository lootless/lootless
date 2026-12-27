// Clients that leave, at every step of every kind of response. The same mistake was found in four places by hand
// (0.10.1): work for a response that has nobody to go to throws, waits for ever, or keeps a file or an upstream
// connection. Here each route is asked on its own, pipelined behind itself, and behind a slow request, over connections
// that are closed, reset, or half-closed after different times, and with only part of the request sent. Afterwards the
// server must have thrown and logged nothing, hold nothing, and still answer.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

const SERVER = fileURLToPath(new URL('./fixtures/disconnects/server.mjs', import.meta.url));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const HOST = 'app.test';

const get = (path, method = 'GET') => `${method} ${path} HTTP/1.1\r\nHost: ${HOST}\r\n\r\n`;
const post = (path, type, body) => `POST ${path} HTTP/1.1\r\nHost: ${HOST}\r\nContent-Type: ${type}\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
const chunked = (path, type, body) => `POST ${path} HTTP/1.1\r\nHost: ${HOST}\r\nContent-Type: ${type}\r\nTransfer-Encoding: chunked\r\n\r\n${body.length.toString(16)}\r\n${body}\r\n0\r\n\r\n`;
const json = (n) => JSON.stringify({ text: 'x'.repeat(n) });
const png = Buffer.from('89504e470d0a1a0a', 'hex').toString('latin1') + 'x'.repeat(50_000);
const upload = `--b\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n${png}\r\n--b--\r\n`;

const REQUESTS = {
  app: [
    ...['/json', '/slow', '/big', '/html', '/nothing', '/redirect', '/refused', '/written', '/isolated', '/files/big.txt', '/files/small.txt', '/files/none.txt', '/none'].map((p) => get(p)),
    get('/files/big.txt', 'HEAD'),
    post('/body', 'application/json', json(100_000)),
    post('/body', 'application/json', json(300_000)), // too large
    chunked('/body', 'application/json', json(100_000)),
    chunked('/body', 'application/json', json(300_000)),
    post('/upload', 'multipart/form-data; boundary=b', upload),
  ],
  shield: [
    ...['/ok', '/slow', '/big', '/parts', '/500', '/broken', '/half', '/early', '/..%2f'].map((p) => get(p)),
    get('/big', 'HEAD'),
    post('/ok', 'application/json', json(100_000)),
    post('/ok', 'text/plain', 'x'.repeat(100_000)),
    post('/ok', 'text/plain', 'x'.repeat(300_000)), // too large
    chunked('/ok', 'text/plain', 'x'.repeat(300_000)),
    chunked('/ok', 'application/json', json(100_000)),
    post('/early', 'text/plain', 'x'.repeat(200_000)),
    post('/slow', 'text/plain', 'x'.repeat(100_000)),
  ],
};
const LEAVE = {
  close: (c) => c.destroy(),
  reset: (c) => c.resetAndDestroy(),
  half: (c) => c.end(), // says it will send no more, and reads on; closed for good a little later
};

function visit(port, text, after, leave, read) {
  return new Promise((resolve) => {
    const c = net.connect(port, '127.0.0.1', () => {
      c.write(text, 'latin1');
      setTimeout(() => {
        LEAVE[leave](c);
        setTimeout(() => c.destroy(), leave === 'half' ? 30 : 0);
      }, after);
    });
    if (read) c.resume(); // the others never read: the server's writes back up
    c.on('error', () => {}).on('close', resolve);
  });
}

const fetchJson = (port, path = '/') => new Promise((resolve, reject) => {
  http.get({ host: '127.0.0.1', port, path, agent: false }, (res) => {
    let t = '';
    res.setEncoding('utf8').on('data', (c) => { t += c; }).on('end', () => resolve(JSON.parse(t)));
  }).on('error', reject);
});
const open = (port) => new Promise((resolve, reject) => {
  const c = net.connect(port, '127.0.0.1', () => resolve(c)).on('error', reject); // stays, for a reset later on
});
const status = (port, path, socket) => new Promise((resolve) => {
  const q = http.get({ host: '127.0.0.1', port, path, headers: { host: HOST }, agent: false, timeout: 5000, ...(socket && { createConnection: () => socket }) }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
  q.on('timeout', () => { q.destroy(); resolve('no answer'); }).on('error', (e) => resolve(e.code));
});

describe('[disconnects]', () => {
  for (const mode of ['app', 'shield']) {
    test(`${mode}: clients that leave at any step cost nothing that stays`, { timeout: 120_000 }, async () => {
      const child = fork(SERVER, [mode], { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
      try {
        const { port, control } = await new Promise((resolve, reject) => {
          child.once('message', resolve);
          child.once('exit', (code) => reject(new Error(`the server exited: ${code}`)));
        });
        const settled = async () => {
          let state;
          const problems = new Set();
          for (let i = 0; i < 40; i++) {
            state = await fetchJson(control);
            for (const p of state.problems) problems.add(p);
            if (state.files === 0 && state.running === 0 && state.connections === 0) break;
            await wait(100);
          }
          return { ...state, problems: [...problems] };
        };
        const slow = get('/slow');
        const failures = [];
        for (const request of REQUESTS[mode]) {
          const visits = [];
          for (const [shape, text] of Object.entries({ alone: request, pipelined: request.repeat(5), queued: slow + request.repeat(5), partial: request.slice(0, Math.floor(request.length * 0.6)) })) {
            for (const leave of Object.keys(LEAVE)) {
              for (const after of [0, 2, 5, 9, 20, 45, 60]) visits.push(visit(port, text, after, leave, shape === 'alone' || after % 2 === 0));
            }
          }
          await Promise.all(visits);
          const name = `${request.split(' HTTP')[0]} (${request.length} bytes)`;
          if (child.exitCode !== null) assert.fail(`${name}: the server ended`);
          const state = await settled();
          if (state.files || state.running || state.connections || state.problems.length) failures.push({ name, ...state });
          if (failures.length > 3) break;
        }
        assert.deepEqual(failures, []);
        // more at once than Shield has upstream connections: none is held
        const path = mode === 'app' ? '/json' : '/ok';
        // Windows refuses connections once some 200 wait for a busy server: opened by the hundred, each accepted before
        // the next (the server has answered one that came after them), then asked all at once
        const sockets = [];
        for (let i = 0; i < 3; i++) {
          sockets.push(...(await Promise.all(Array.from({ length: 100 }, () => open(port)))));
          assert.equal(await status(port, path), 200);
        }
        const answers = await Promise.all(sockets.map((c) => status(port, path, c)));
        for (const c of sockets) c.destroy();
        assert.equal(answers.length, 300);
        assert.deepEqual([...new Set(answers)], [200]);
      } finally {
        child.kill();
      }
    });
  }
});
