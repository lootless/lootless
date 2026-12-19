// A Lootless app beside an Express app in one process (its own file: node --test runs each file in its own process,
// and Shield's strict lockdown in compat.test.js would otherwise apply here).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createApp } from '../../src/index.js';

test('a Lootless app and an Express app in one process, with lockdown', { timeout: 30_000 }, async () => {
  const app = createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['app.test'], logger: { info() {}, warn() {}, error() {} }, hostChecks: false, egress: false });
  app.get('/', { public: true }, () => ({ from: 'lootless' }));
  const a = await app.listen(0);
  const e = express();
  e.get('/', (req, res) => res.json({ from: 'express' }));
  const b = e.listen(0, '127.0.0.1');
  await new Promise((r) => b.once('listening', r));
  const get = (port) => new Promise((resolve) => http.get({ port, path: '/', headers: { host: 'app.test' } }, (r) => {
    let t = '';
    r.on('data', (c) => (t += c));
    r.on('end', () => resolve(JSON.parse(t)));
  }));
  try {
    assert.deepEqual(await get(a.address().port), { from: 'lootless' });
    assert.deepEqual(await get(b.address().port), { from: 'express' });
  } finally {
    a.close();
    b.close();
  }
});

