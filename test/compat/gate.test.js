// The request gate under lootless-start (src/start-gate.js) in front of frameworks as they are: requests that mean one
// thing get the answer they got without it, and the others do not arrive.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import fastify from 'fastify';
import { Server } from 'socket.io';
import { installGate } from '../../src/start-gate.js';

const lines = [];
const show = (req) => ({ url: req.url, body: req.body ?? null, original: req.headers['x-original-url'] ?? null });
const ask = (port, path, { method = 'GET', headers = {}, body } = {}) => new Promise((resolve, reject) => {
  const r = http.request({ port, path, method, headers, agent: false }, (res) => {
    let text = '';
    res.setEncoding('utf8').on('data', (c) => { text += c; }).on('end', () => resolve({ status: res.statusCode, text }));
  });
  r.on('error', reject);
  r.end(body);
});
const JSON_BODY = { 'content-type': 'application/json' };
const GOOD = [['/'], ['/a/b?x=1&y=%2F..'], ['/a%20b/%C3%A9'], ['/a/'], ['/p', { method: 'POST', headers: JSON_BODY, body: '{"a":1}' }], ['/p', { method: 'POST', headers: { ...JSON_BODY, 'transfer-encoding': 'chunked' }, body: '{"a":2}' }]];
const SOCKET = '/socket.io/?EIO=4&transport=polling';

test('express, fastify, and socket.io behind the request gate', { timeout: 30_000 }, async () => {
  const e = express();
  e.use(express.json());
  e.use((req, res) => res.json(show(req)));
  const f = fastify();
  f.all('/*', async (req) => show(req));
  await f.listen({ port: 0, host: '127.0.0.1' });
  const s = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(show(req)));
  });
  const io = new Server(s);
  const servers = { express: e.listen(0), fastify: f.server, 'socket.io': s.listen(0) };
  await Promise.all(Object.values(servers).map((x) => x.listening || new Promise((r) => x.once('listening', r))));
  const answers = async () => {
    const out = {};
    for (const [name, server] of Object.entries(servers)) for (const [path, options] of GOOD) out[`${name} ${path} ${options?.headers?.['transfer-encoding'] ?? ''}`] = await ask(server.address().port, path, options);
    return out;
  };
  try {
    const before = await answers();
    assert.ok(Object.values(before).every((r) => r.status === 200));
    assert.equal(installGate({ mode: 'enforce', log: (l) => lines.push(l) }), true); // servers made before it as well
    assert.deepEqual(await answers(), before);
    assert.deepEqual(lines, [], 'nothing said about them');
    assert.match((await ask(servers['socket.io'].address().port, SOCKET)).text, /^0\{"sid"/);
    for (const [name, server] of Object.entries(servers)) {
      const { port } = server.address();
      for (const path of ['/a%2fb', '//a', '/a/%2e%2e/b']) assert.equal((await ask(port, path)).status, 400, `${name} ${path}`);
      assert.equal(JSON.parse((await ask(port, '/a', { headers: { 'x-original-url': '/admin' } })).text).original, null, name);
    }
  } finally {
    io.close();
    await f.close();
    for (const x of Object.values(servers)) x.close();
  }
});
