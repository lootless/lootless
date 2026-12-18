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
// This runs in development mode, with Vault keys in this process. In production, run the key server
// (npx lootless-keyd) and pass createVault({ remote: { socketPath, token } }); see the README.
import { scryptSync, randomBytes, timingSafeEqual } from 'node:crypto';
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
const hashPassword = (password, salt) => scryptSync(password, salt, 32);
for (const [name, password] of [['alice', 'correct horse'], ['bob', 'battery staple']]) {
  const salt = randomBytes(16);
  db.prepare('INSERT INTO users VALUES (?, ?, ?, ?)').run(randomBytes(8).toString('hex'), name, salt, hashPassword(password, salt));
}

// ── Vault: per-user keys, stored wrapped in the database ──
const vault = createVault({
  env: 'development',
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
const iso = createIsolation({ env: 'development', vault });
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
const sessions = new Map(); // session id → user id (use a real store in production)
const app = createApp({
  env: 'development',
  secret: process.env.LOOTLESS_SECRET, // development generates one if missing
  authenticate: (ctx) => {
    const sid = ctx.cookies.getSigned('sid');
    const id = sid && sessions.get(sid);
    return id ? db.prepare('SELECT id, name FROM users WHERE id = ?').get(id) : null;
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
          del.onclick = () => api('/api/notes/' + encodeURIComponent(n.id), { method: 'DELETE' }).then(load);
          li.append(b, p, del);
          return li;
        }));
      }
      document.getElementById('new').onsubmit = (e) => {
        e.preventDefault();
        const f = new FormData(e.target);
        api('/api/notes', { method: 'POST', body: JSON.stringify({ title: f.get('title'), body: f.get('body') }) })
          .then(() => { e.target.reset(); load(); });
      };
      load();
    </script>`);
});

app.post('/login', {
  public: true,
  rateLimit: { max: 5, windowMs: 60_000 },
  body: { username: s.string({ max: 50 }), password: s.string({ max: 200 }) },
}, (ctx) => {
  const user = db.prepare('SELECT * FROM users WHERE name = ?').get(ctx.body.username);
  const dummy = Buffer.alloc(16);
  // the same work whether or not the user exists, so timing does not reveal which names exist
  const ok = timingSafeEqual(hashPassword(ctx.body.password, user?.salt ?? dummy), user?.hash ?? Buffer.alloc(32));
  if (!user || !ok) throw new HttpError(401, 'Invalid credentials');
  const sid = randomBytes(24).toString('base64url');
  sessions.set(sid, user.id);
  ctx.cookies.set('sid', sid, { signed: true, maxAge: 8 * 3600 });
  ctx.redirect('/');
});

app.post('/logout', (ctx) => {
  sessions.delete(ctx.cookies.getSigned('sid'));
  ctx.cookies.set('sid', '', { maxAge: 0 });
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
