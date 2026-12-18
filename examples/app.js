// Guestbook example: login (signed cookie session) + CSRF-protected forms + auto-escaping
// Run: npm run example  →  http://localhost:3000
import { createApp, html, s, HttpError } from '../src/index.js';
import { scryptSync, timingSafeEqual, randomBytes } from 'node:crypto';

// In-memory demo DB (passwords stored as scrypt hashes)
const hash = (pw, salt) => scryptSync(pw, salt, 32);
const salt = randomBytes(16);
const users = new Map([['alice', { name: 'alice', salt, hash: hash('correct horse', salt) }]]);
const sessions = new Map(); // sid -> username
const posts = [];

const app = createApp({
  env: 'development',
  secret: process.env.LOOTLESS_SECRET, // in development mode, a temporary one is generated if missing
  authenticate: (ctx) => {
    const sid = ctx.cookies.getSigned('sid');
    return sid && sessions.has(sid) ? users.get(sessions.get(sid)) : null;
  },
});

const layout = (ctx, body) => html`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Lootless Guestbook</title>
<style nonce="${ctx.nonce}">body{font-family:system-ui;max-width:40rem;margin:2rem auto}li{margin:.5rem 0}</style>
</head><body>${body}</body></html>`;

app.get('/', { public: true }, (ctx) => {
  const token = ctx.csrfToken();
  return layout(ctx, html`
    <h1>Guestbook</h1>
    <p><a href="/me">My info (login required)</a></p>
    <form method="post" action="/login">
      <input type="hidden" name="_csrf" value="${token}">
      <input name="username" placeholder="alice"> <input name="password" type="password" placeholder="correct horse">
      <button>Log in</button>
    </form>
    <form method="post" action="/posts">
      <input type="hidden" name="_csrf" value="${token}">
      <input name="message" maxlength="200" placeholder="Try <script>alert(1)</script>" size="40">
      <button>Post</button>
    </form>
    <ul>${posts.map((p) => html`<li><b>${p.author}</b>: ${p.message}</li>`)}</ul>`);
});

app.post(
  '/login',
  { public: true, rateLimit: { max: 5, windowMs: 60_000 }, body: { username: s.string({ max: 50 }), password: s.string({ max: 200 }) } },
  (ctx) => {
    const u = users.get(ctx.body.username);
    // perform the same work whether or not the user exists (prevents leaking account existence via timing)
    const ok = timingSafeEqual(hash(ctx.body.password, u?.salt ?? salt), u?.hash ?? Buffer.alloc(32));
    if (!u || !ok) throw new HttpError(401, 'Invalid credentials');
    const sid = randomBytes(24).toString('base64url');
    sessions.set(sid, u.name);
    ctx.cookies.set('sid', sid, { signed: true, maxAge: 3600 });
    ctx.redirect('/');
  },
);

app.post('/posts', { public: true, body: { message: s.string({ min: 1, max: 200 }) } }, (ctx) => {
  posts.unshift({ author: 'anonymous', message: ctx.body.message });
  ctx.redirect('/');
});

// omitting options makes the route private: it runs only if authenticate() returns a user
app.get('/me', (ctx) => ({ name: ctx.user.name }));

const server = await app.listen(3000);
console.log(`http://localhost:${server.address().port}`);
