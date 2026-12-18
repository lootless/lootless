// The examples must keep working: start examples/notes and use it the way a browser would.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

test('examples/notes: sign in, add, list, and delete notes; another user sees none of them', async () => {
  const child = spawn(process.execPath, [fileURLToPath(new URL('../examples/notes/app.js', import.meta.url))], {
    env: { ...process.env, PORT: '0', NODE_NO_WARNINGS: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stderr.on('data', (d) => (out += d));
  try {
    const base = await new Promise((resolve, reject) => {
      child.stdout.on('data', (d) => {
        out += d;
        const m = /http:\/\/localhost:(\d+)/.exec(out);
        if (m) resolve(`http://localhost:${m[1]}`);
      });
      child.once('exit', (code) => reject(new Error(`example exited (${code}): ${out}`)));
    });
    assert.match(out, /notes\.create\s+write owner \(resource notes\)/, 'the permission report is printed');

    const browser = () => {
      const jar = new Map();
      const request = async (path, init = {}) => {
        const res = await fetch(base + path, { redirect: 'manual', ...init, headers: { cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; '), ...init.headers } });
        for (const c of res.headers.getSetCookie()) {
          const [pair] = c.split(';');
          const i = pair.indexOf('=');
          jar.set(pair.slice(0, i), pair.slice(i + 1));
        }
        return res;
      };
      return {
        request,
        async signIn(username, password) {
          const page = await (await request('/')).text();
          const csrf = /name="_csrf" value="([^"]+)"/.exec(page)[1];
          const res = await request('/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base }, body: new URLSearchParams({ _csrf: csrf, username, password }) });
          assert.equal(res.status, 303);
          const home = await (await request('/')).text();
          return /data-csrf="([^"]+)"/.exec(home)[1];
        },
      };
    };
    const api = (b, csrf) => (path, method = 'GET', body) => b.request(path, { method, headers: { 'content-type': 'application/json', 'x-csrf-token': csrf, origin: base }, body: body && JSON.stringify(body) });

    const alice = browser();
    const a = api(alice, await alice.signIn('alice', 'correct horse'));
    const created = await (await a('/api/notes', 'POST', { title: 'Groceries', body: 'eggs <b>and</b> milk' })).json();
    assert.equal(created.title, 'Groceries');
    assert.equal(created.body, 'eggs <b>and</b> milk');
    const list = await (await a('/api/notes')).json();
    assert.deepEqual(list.map((n) => n.title), ['Groceries']);

    const bob = browser();
    const b = api(bob, await bob.signIn('bob', 'battery staple'));
    assert.deepEqual(await (await b('/api/notes')).json(), []);
    const attempt = await (await b(`/api/notes/${created.id}`, 'DELETE')).json();
    assert.equal(attempt.deleted, false, "bob cannot delete alice's note");
    assert.equal((await (await a('/api/notes')).json()).length, 1);
    assert.equal((await (await a(`/api/notes/${created.id}`, 'DELETE')).json()).deleted, true);
    assert.deepEqual(await (await a('/api/notes')).json(), []);
    // signed out: the API refuses
    assert.equal((await browser().request('/api/notes')).status, 401);
  } finally {
    child.kill();
  }
});
