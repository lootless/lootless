// 방명록 예제: 로그인(서명 쿠키 세션) + CSRF 보호 폼 + 자동 이스케이프
// 실행: npm run example  →  http://localhost:3000
import { createApp, html, s, HttpError } from '../src/index.js';
import { scryptSync, timingSafeEqual, randomBytes } from 'node:crypto';

// 데모용 메모리 DB (비밀번호는 scrypt 해시로 저장)
const hash = (pw, salt) => scryptSync(pw, salt, 32);
const salt = randomBytes(16);
const users = new Map([['alice', { name: 'alice', salt, hash: hash('correct horse', salt) }]]);
const sessions = new Map(); // sid -> username
const posts = [];

const app = createApp({
  env: 'development',
  secret: process.env.LOOTLESS_SECRET, // 개발 모드에서는 없으면 임시 생성
  authenticate: (ctx) => {
    const sid = ctx.cookies.getSigned('sid');
    return sid && sessions.has(sid) ? users.get(sessions.get(sid)) : null;
  },
});

const layout = (ctx, body) => html`<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><title>Lootless 방명록</title>
<style nonce="${ctx.nonce}">body{font-family:system-ui;max-width:40rem;margin:2rem auto}li{margin:.5rem 0}</style>
</head><body>${body}</body></html>`;

app.get('/', { public: true }, (ctx) => {
  const token = ctx.csrfToken();
  return layout(ctx, html`
    <h1>방명록</h1>
    <p><a href="/me">내 정보 (로그인 필요)</a></p>
    <form method="post" action="/login">
      <input type="hidden" name="_csrf" value="${token}">
      <input name="username" placeholder="alice"> <input name="password" type="password" placeholder="correct horse">
      <button>로그인</button>
    </form>
    <form method="post" action="/posts">
      <input type="hidden" name="_csrf" value="${token}">
      <input name="message" maxlength="200" placeholder="<script>alert(1)</script> 넣어보세요" size="40">
      <button>남기기</button>
    </form>
    <ul>${posts.map((p) => html`<li><b>${p.author}</b>: ${p.message}</li>`)}</ul>`);
});

app.post(
  '/login',
  { public: true, rateLimit: { max: 5, windowMs: 60_000 }, body: { username: s.string({ max: 50 }), password: s.string({ max: 200 }) } },
  (ctx) => {
    const u = users.get(ctx.body.username);
    // 사용자 유무와 관계없이 같은 연산을 수행 (타이밍으로 계정 존재 여부 유출 방지)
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

// 옵션을 생략하면 비공개 라우트: authenticate()가 사용자를 돌려줘야만 실행됨
app.get('/me', (ctx) => ({ name: ctx.user.name }));

const server = await app.listen(3000);
console.log(`http://localhost:${server.address().port}`);
