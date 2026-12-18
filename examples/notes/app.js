// Notes: a small app that uses every layer of Lootless.
//
//   npm run example:notes   →   http://localhost:3000   (sign in as alice / correct horse, or bob / battery staple)
//
// - Pages are rendered in the main process with auto-escaping templates and a nonce-based CSP.
// - The notes API runs in the wasm tier: a fresh sandbox per request, which can only call broker ops.
// - The ops come from broker.resource(): every query is scoped to the signed-in user by construction.
// - Note bodies are encrypted per user with Vault: the database only ever holds ciphertext.
// - The permission report is printed at startup (development).
//
// This is a development setup: Vault keys and sandboxes live in this process, and data in memory. For production, run
// the key server (npx lootless-keyd) and the sandbox host, and pass remote: ... to createVault and iso.wasm(); see the
// README. The example refuses to start with NODE_ENV=production so it is not deployed by accident.
import { scrypt, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

if (process.env.NODE_ENV === 'production') throw new Error('examples/notes is a development example; see its header for production');
const ENV = 'development';
import { DatabaseSync } from 'node:sqlite';
import { createApp, html, s, HttpError } from '../../src/index.js';
import { createIsolation, dbAdapters } from '../../src/isolation/index.js';
import { createVault, generateVaultKey } from '../../src/vault.js';

// ── Database (in memory for the example) ──
const db = new DatabaseSync(':memory:');
db.exec(`
  CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, salt BLOB NOT NULL, hash BLOB NOT NULL);
  CREATE TABLE user_keys (sub TEXT PRIMARY KEY, wrapped TEXT NOT NULL);
  CREATE TABLE notes (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT,
                      created_at INTEGER NOT NULL DEFAULT (unixepoch()));
`);
// scrypt runs on the thread pool (async), so a burst of logins does not stall the server
const scryptAsync = promisify(scrypt);
const hashPassword = (password, salt) => scryptAsync(password, salt, 32, { N: 2 ** 15, maxmem: 64 * 1024 * 1024 });
for (const [name, password] of [['alice', 'correct horse'], ['bob', 'battery staple']]) {
  const salt = randomBytes(16);
  db.prepare('INSERT INTO users VALUES (?, ?, ?, ?)').run(randomBytes(8).toString('hex'), name, salt, await hashPassword(password, salt));
}

// ── Vault: per-user keys, stored wrapped in the database ──
const vault = createVault({
  env: ENV,
  keys: [{ id: 'k1', key: process.env.VAULT_KEY ?? generateVaultKey() }], // a fresh key each run: data is in memory anyway
  fields: { 'notes.body': { pad: 64 } },
  store: {
    get: async (sub) => db.prepare('SELECT wrapped FROM user_keys WHERE sub = ?').get(sub)?.wrapped ?? null,
    create: async (sub, wrapped) => {
      db.prepare('INSERT OR IGNORE INTO user_keys VALUES (?, ?)').run(sub, wrapped);
      return db.prepare('SELECT wrapped FROM user_keys WHERE sub = ?').get(sub).wrapped;
    },
    replace: async (sub, wrapped) => void db.prepare('UPDATE user_keys SET wrapped = ? WHERE sub = ?').run(wrapped, sub),
    delete: async (sub) => void db.prepare('DELETE FROM user_keys WHERE sub = ?').run(sub),
  },
});

// ── Isolation: broker ops and a wasm pool for the handlers ──
const iso = createIsolation({ env: ENV, vault });
iso.broker.resource('notes', {
  db: dbAdapters.sqlite(db),
  owner: 'owner_id',
  columns: { title: s.string({ min: 1, max: 120 }), body: s.string({ max: 5_000 }).optional() },
  encrypted: ['body'],
  select: ['created_at'],
  list: { limit: 50, orderBy: 'created_at', desc: true },
  ops: ['list', 'create', 'delete'],
});
const sandbox = iso.wasm({ source: new URL('./handlers.wasm.js', import.meta.url) });

// ── App ──
// ── Sessions: server-side expiry; signing out ends every session of that user (use a shared store in production) ──
const SESSION_MS = 8 * 3600_000;
const sessions = new Map(); // session id → { userId, expiresAt }
const sessionUser = (sid) => {
  const s = sid && sessions.get(sid);
  if (!s) return null;
  if (s.expiresAt <= Date.now()) {
    sessions.delete(sid);
    return null;
  }
  return s.userId;
};
const endSessions = (userId) => {
  for (const [sid, s] of sessions) if (s.userId === userId || s.expiresAt <= Date.now()) sessions.delete(sid);
};

// ── Login throttling: failed attempts per (account, address) and per address; successful logins do not count.
// Not per account alone: that would let anyone lock a user out by failing on purpose. ──
const failures = new Map(); // key → { n, until }
const FAIL_LIMIT = 5;
const FAIL_WINDOW_MS = 15 * 60_000;
const blocked = (key) => {
  const f = failures.get(key);
  return f !== undefined && f.until > Date.now() && f.n >= FAIL_LIMIT;
};
const fail = (key) => {
  const f = failures.get(key);
  failures.set(key, f && f.until > Date.now() ? { n: f.n + 1, until: f.until } : { n: 1, until: Date.now() + FAIL_WINDOW_MS });
  if (failures.size > 100_000) failures.delete(failures.keys().next().value);
};
const app = createApp({
  env: ENV,
  secret: process.env.LOOTLESS_SECRET, // development generates one if missing
  authenticate: (ctx) => {
    const id = sessionUser(ctx.cookies.getSigned('sid'));
    return id ? db.prepare('SELECT id, name FROM users WHERE id = ?').get(id) ?? null : null;
  },
});

const page = (ctx, body) => html`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Lootless notes</title>
<style nonce="${ctx.nonce}">body{font-family:system-ui;max-width:42rem;margin:2rem auto;padding:0 1rem}li{margin:.6rem 0}
input,textarea{display:block;width:100%;margin:.3rem 0}small{color:#666}</style>
</head><body>${body}</body></html>`;

app.get('/', { public: true }, async (ctx) => {
  const token = ctx.csrfToken();
  if (!(await ctx.authenticate())) {
    return page(ctx, html`<h1>Notes</h1>
      <form method="post" action="/login">
        <input type="hidden" name="_csrf" value="${token}">
        <input name="username" placeholder="alice" autocomplete="username">
        <input name="password" type="password" placeholder="correct horse" autocomplete="current-password">
        <button>Sign in</button>
      </form>`);
  }
  // The script only talks to the JSON API; the CSRF token travels in a header. Note content is inserted with
  // textContent, never as HTML.
  return page(ctx, html`<h1>${ctx.user.name}'s notes</h1>
    <form id="new" data-csrf="${token}"><input name="title" placeholder="Title" maxlength="120" required>
      <textarea name="body" placeholder="Encrypted at rest" maxlength="5000"></textarea><button>Add</button></form>
    <p id="error" role="alert"></p>
    <ul id="notes"></ul>
    <form method="post" action="/logout"><input type="hidden" name="_csrf" value="${token}"><button>Sign out</button></form>
    <script nonce="${ctx.nonce}">
      const csrf = document.getElementById('new').dataset.csrf;
      const api = (path, init = {}) => fetch(path, { ...init, headers: { 'content-type': 'application/json', 'x-csrf-token': csrf, ...init.headers } })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(r.status))));
      async function load() {
        const list = document.getElementById('notes');
        list.replaceChildren(...(await api('/api/notes')).map((n) => {
          const li = document.createElement('li');
          const b = document.createElement('b');
          b.textContent = n.title;
          const p = document.createElement('div');
          p.textContent = n.body ?? '';
          const del = document.createElement('button');
          del.textContent = 'Delete';
          del.onclick = () => api('/api/notes/' + encodeURIComponent(n.id), { method: 'DELETE' }).then(load, fail);
          li.append(b, p, del);
          return li;
        }));
      }
      document.getElementById('new').onsubmit = (e) => {
        e.preventDefault();
        const f = new FormData(e.target);
        api('/api/notes', { method: 'POST', body: JSON.stringify({ title: f.get('title'), body: f.get('body') }) })
          .then(() => { e.target.reset(); load(); }, fail);
      };
      function fail(err) { document.getElementById('error').textContent = 'Request failed (' + err.message + ')'; }
      load().catch(fail);
    </script>`);
});

// Behind a reverse proxy, set trustProxy: true in createApp so ctx.ip is the client's address, not the proxy's.
app.post('/login', {
  public: true,
  rateLimit: { max: 30, windowMs: 60_000 }, // a coarse cap per address; failures are throttled below
  body: { username: s.string({ max: 50 }), password: s.string({ max: 200 }) },
}, async (ctx) => {
  const address = `ip:${ctx.ip}`;
  const account = `user:${ctx.body.username.toLowerCase()}|${address}`;
  if (blocked(account) || blocked(address)) throw new HttpError(429, 'Too many failed attempts; try again later');
  const user = db.prepare('SELECT * FROM users WHERE name = ?').get(ctx.body.username);
  // the same work whether or not the user exists, so timing does not reveal which names exist
  const hash = await hashPassword(ctx.body.password, user?.salt ?? Buffer.alloc(16));
  if (!user || !timingSafeEqual(hash, user.hash)) {
    fail(account);
    fail(address);
    throw new HttpError(401, 'Invalid credentials');
  }
  failures.delete(account);
  sessions.delete(ctx.cookies.getSigned('sid')); // the session this browser had before, if any
  const sid = randomBytes(24).toString('base64url');
  sessions.set(sid, { userId: user.id, expiresAt: Date.now() + SESSION_MS });
  ctx.cookies.set('sid', sid, { signed: true, maxAge: SESSION_MS / 1000 });
  ctx.cookies.set('csrf', '', { maxAge: 0 }); // a fresh CSRF token for the signed-in user
  ctx.redirect('/');
});

// Public, so a browser whose session already ended can still clear its cookies; the CSRF check still applies.
app.post('/logout', { public: true }, async (ctx) => {
  const user = await ctx.authenticate();
  if (user) endSessions(user.id);
  sessions.delete(ctx.cookies.getSigned('sid'));
  ctx.cookies.set('sid', '', { maxAge: 0 });
  ctx.cookies.set('csrf', '', { maxAge: 0 });
  ctx.redirect('/');
});

// The API: each route runs its handler in the sandbox, holding only the ops listed here.
app.get('/api/notes', { isolate: { pool: sandbox, handler: 'listNotes', ops: ['notes.list'] } });
app.post('/api/notes', {
  body: { title: s.string({ min: 1, max: 120 }), body: s.string({ max: 5_000 }).optional() },
  isolate: { pool: sandbox, handler: 'createNote', ops: ['notes.create'] },
});
app.delete('/api/notes/:id', { isolate: { pool: sandbox, handler: 'deleteNote', ops: ['notes.delete'] } });

const port = Number(process.env.PORT ?? 3000);
const server = await app.listen(port);
console.log(`notes example: http://localhost:${server.address().port}`);
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, async () => { server.close(); await iso.close(); process.exit(0); });

export { app, server, iso, db };
