// The examples must keep working: start examples/notes and use it the way a browser would.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

test('examples/notes: sign in, add, list, and delete notes; another user sees none of them', { timeout: 60_000 }, async () => {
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
        jar,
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

    // Found by an internal audit (2026-12-19): sessions never expired on the server, an earlier session survived a new
    // sign-in and sign-out, the CSRF token survived sign-in, and signing out with an ended session failed.
    const carol = browser();
    const page = await (await carol.request('/')).text();
    const before = /name="_csrf" value="([^"]+)"/.exec(page)[1];
    await carol.signIn('alice', 'correct horse');
    assert.notEqual(carol.jar.get('csrf') ?? '', before, 'a new CSRF token after sign-in');
    const firstSid = carol.jar.get('sid');
    const other = browser();
    await other.signIn('alice', 'correct horse'); // alice on a second device
    const secondCsrf = await carol.signIn('alice', 'correct horse');
    const reuse = (sid) => fetch(base + '/api/notes', { headers: { cookie: `sid=${sid}` } }).then((r) => r.status);
    assert.equal(await reuse(firstSid), 401, 'the session this browser had before is ended by signing in again');
    assert.equal((await other.request('/api/notes')).status, 200);
    const signOut = await carol.request('/logout', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base }, body: new URLSearchParams({ _csrf: secondCsrf }) });
    assert.equal(signOut.status, 303);
    assert.equal((await other.request('/api/notes')).status, 401, 'signing out ends every session of the user');
    // signing out again, with no session left, still works and clears cookies
    const page2 = await (await carol.request('/')).text();
    const csrf2 = /name="_csrf" value="([^"]+)"/.exec(page2)[1];
    const again = await carol.request('/logout', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base }, body: new URLSearchParams({ _csrf: csrf2 }) });
    assert.equal(again.status, 303);

    // failed sign-ins are throttled; successful ones are not counted
    const mallory = browser();
    const p = await (await mallory.request('/')).text();
    const c = /name="_csrf" value="([^"]+)"/.exec(p)[1];
    const tryLogin = (password) => mallory.request('/login', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: base }, body: new URLSearchParams({ _csrf: c, username: 'bob', password }) }).then((r) => r.status);
    for (let i = 0; i < 5; i++) assert.equal(await tryLogin('wrong'), 401);
    assert.equal(await tryLogin('battery staple'), 429);
  } finally {
    child.kill();
  }
});
