# Lootless

> **Get breached. Lose nothing.** — 뚫려도, 가져갈 게 없다.

**기본값이 안전한(secure-by-default) Node.js 웹 프레임워크이자 격리 계층.** 의존성 없음 (Node ≥ 24).

이름의 뜻: *loot*(전리품) + *-less*(없음). 모든 공격을 막는 벽을 약속하는 대신, 공격이 성공해도 공격자가 얻을 것이 없게 만듭니다.

> 안전한 코드가 가장 쉬운 코드가 되어야 하고, 위험한 코드는 `unsafe`라는 이름을 직접 타이핑해야만 쓸 수 있어야 한다.

```js
import { createApp, html, s } from 'lootless';

const app = createApp({
  secret: process.env.LOOTLESS_SECRET,      // 32바이트 이상 필수
  allowedHosts: ['example.com'],           // 운영 환경 필수
  authenticate: (ctx) => findUserBySession(ctx.cookies.getSigned('sid')),
});

app.get('/hello', { public: true, query: { name: s.string({ max: 50 }) } },
  (ctx) => html`<h1>안녕, ${ctx.query.name}</h1>`);   // 자동 이스케이프

app.post('/posts', { body: { title: s.string({ max: 200 }) } },
  (ctx) => db.insert(ctx.user.id, ctx.body.title));  // 인증 + CSRF + 검증 자동

await app.listen(3000);   // 기본 바인딩 127.0.0.1
```

## 핵심 원칙

| 원칙 | 구체적으로 |
|---|---|
| **기본 거부** | 라우트는 기본이 *비공개*. 공개하려면 `{ public: true }`를 명시해야 함 |
| **실패 시 차단(fail closed)** | 시크릿 누락·짧은 시크릿·`allowedHosts` 누락·**오타 난 옵션**은 서버 시작 자체가 실패 |
| **검증된 입력만 노출** | `ctx.query/body/params`에는 스키마를 통과한 값만 있음. 원본은 `ctx.unsafe.*` |
| **위험은 이름으로 드러냄** | `unsafeRaw()`, `ctx.unsafe.rawBody`, `ctx.unsafe.setHeader()` |
| **운영 모드가 기본** | `env` 미지정 시 production으로 동작 |

## 기본으로 막아주는 공격

| 공격 | 방어 |
|---|---|
| **XSS** | `html` 템플릿 자동 이스케이프. `ctx.html()`은 문자열을 거부하고, 핸들러가 생 문자열을 반환하면 에러. `href/src`의 `javascript:`·`data:` 무력화. `<script>` 본문·`on*` 속성·따옴표 없는 속성에 보간하면 예외 발생. 요청마다 nonce 기반 CSP(`strict-dynamic`) 적용 |
| **CSRF** | 상태 변경 메서드에 기본 적용. Fetch Metadata(`Sec-Fetch-Site`) 검사, `Origin` 검사, HMAC 서명된 double-submit 토큰(`__Host-` 쿠키, SameSite=Strict) |
| **SQL 인젝션** | `sql` 태그드 템플릿. 값은 항상 바인딩 파라미터로 처리되고 `sql(문자열)` 호출은 금지. 식별자는 `sql.ident()` 화이트리스트로만 받음 |
| **Mass assignment** | 스키마에 없는 필드가 오면 400 |
| **Prototype pollution** | JSON 파싱 단계에서 `__proto__`/`constructor`/`prototype` 키 제거 |
| **HTTP parameter pollution** | 같은 쿼리 키가 중복되면 400 (배열 스키마가 아닌 경우) |
| **경로 조작** | 라우팅 전에 `..`, `%2f`, `%5c`, `\`, 널 바이트, `//` 거부. 정적 파일은 숨김 파일·심볼릭 링크 탈출·윈도우 예약어/ADS(`:`) 차단, SVG 미제공 |
| **Open redirect** | `ctx.redirect()`는 상대 경로나 `redirectHosts`에 등록된 HTTPS 호스트만 허용 |
| **Host header injection / DNS rebinding** | `allowedHosts`에 없는 Host는 400 |
| **클릭재킹 등** | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, COOP/CORP, `nosniff`, `Referrer-Policy: no-referrer`, Permissions-Policy, HTTPS일 때 HSTS |
| **세션 탈취·변조** | 쿠키 기본값 HttpOnly·Secure·SameSite=Lax·`__Host-` 접두사. HKDF로 용도별 키를 분리한 HMAC 서명 쿠키 |
| **DoS** | 본문 100KB 제한, 파라미터 수 제한, 문자열 기본 최대 1000자, 전역/라우트별 rate limit, 헤더·요청 타임아웃 |
| **정보 노출** | 운영 모드의 500 응답은 일반 메시지와 requestId만 반환. 검증 에러에 입력값을 되돌려주지 않음. `X-Powered-By` 없음 |
| **메서드 남용** | TRACE 등은 501, 그 외 잘못된 메서드는 405 + `Allow` |

보안 이벤트(CSRF 거부, 잘못된 Host, rate limit, open redirect 시도, 인가 실패)는 `onSecurityEvent`로 전달됩니다.

## API 요약

### 라우트 옵션
```js
app.get(path, {
  public: true,                        // 생략하면 인증 필요
  allow: (user, ctx) => user.isAdmin,  // 인가 (true를 반환해야 통과)
  params: { id: s.int({ min: 1 }) },   // 생략하면 [A-Za-z0-9._~-]{1,200}만 허용
  query:  { q: s.string() },
  body:   { ... },                     // POST/PUT/PATCH/DELETE 전용
  csrf: false,                         // Bearer 토큰 API·웹훅 등에서만 명시적으로 해제
  rateLimit: { max: 5, windowMs: 60_000 },
  bodyLimit: 1024,
}, handler);
```

### 핸들러 반환값
- `html\`...\`` → HTML 응답
- 객체/배열 → JSON 응답 (`<`, `>`, `&`는 이스케이프)
- `undefined` → 204
- 문자열 → **에러** (`ctx.text()`를 명시적으로 사용)

### 스키마 `s`
`s.string({min,max,pattern,trim})`, `s.number()`, `s.int()`, `s.boolean()`, `s.enum([...])`, `s.array(item,{max})`, `s.object(shape,{unknown:'reject'|'strip'})`, `s.email()`, `s.uuid()`, `.optional()`, `.default(v)`

### 템플릿에 데이터 넘기기
```js
html`${jsonScript('state', data)}
     <script nonce="${ctx.nonce}">const state = JSON.parse(document.getElementById('state').textContent)</script>`
```

## 격리 모드 (실험적): 뚫려도 자기 데이터뿐

핸들러를 같은 프로세스가 아니라 **사용자 전용 샌드박스 프로세스**에서 실행합니다. 샌드박스의 상태는 다음과 같습니다.
- 환경변수가 비어 있고(시크릿 없음), 허용된 코드 디렉터리 외의 파일은 읽을 수 없습니다.
- 파일 쓰기, 프로세스 생성, 워커가 모두 막혀 있습니다.
- 데이터는 서명된 capability 토큰을 거쳐 **브로커의 좁은 함수**로만 접근합니다.

```js
import { createIsolation } from 'lootless/isolation';

const iso = createIsolation();
iso.broker.define('notes.list', {}, (cap) => db.notes.where({ owner: cap.sub }));  // 범위는 서명된 토큰이 결정
const pool = iso.pool({ module: new URL('./handlers.js', import.meta.url) });

app.get('/notes', { isolate: { pool, handler: 'listNotes', ops: ['notes.list'] } });
```

격리 등급은 두 가지이고, 라우트마다 고를 수 있습니다.

| | `iso.pool()` 프로세스 등급 | `iso.cells()` 셀 등급 |
|---|---|---|
| 단위 | 사용자당 OS 프로세스 | 샤드 프로세스 안의 사용자당 V8 isolate |
| 사용자당 메모리 | 약 38MB | 약 10MB |
| 탈출 시 피해 범위 | 그 사용자 | 같은 샤드에 지금 배정된 사용자들 |
| 용도 | 결제·개인정보 | 일반 라우트 |

셀은 프로세스 전역 API(V8 플래그, kill, 중첩 워커, sqlite 등)를 봉인합니다. 봉인은 차단 목록 방식이라, **API 표면 감사 테스트**가 셀에서 보이는 모든 API를 검토된 스냅샷과 비교합니다. 그래서 Node 업그레이드로 새 API가 생기면 테스트가 실패합니다.

`test/isolation.test.js`에는 **일부러 RCE를 심은 엔드포인트**가 있습니다. 공격 코드는 다음을 시도하고, 모두 실패하는 것을 검증합니다.
- `.env` 읽기, 웹셸 쓰기, 명령 실행
- 토큰을 위조해 다른 사용자 데이터 요청
- 백도어를 심어 다른 사용자 요청 가로채기

### 운영 배포: 네트워크 없는 샌드박스 호스트

Node 권한 모델은 네트워크를 막지 못하고, 힙 바깥 메모리(Buffer)도 제한하지 못합니다. 그래서 운영에서는 샌드박스를 **네트워크 없는 별도 컨테이너**에서 띄웁니다.

```js
// 앱 컨테이너
iso.pool({ module, remote: '/run/lootless/host.sock' });   // 또는 iso.cells({ ..., remote })
// 샌드박스 호스트 컨테이너 (--network none, mem_limit)
startSandboxHost({ socketPath: '/run/lootless/host.sock', appDir: '/app/handlers' });
```

권장 설정은 [`test/os/compose.yaml`](test/os/compose.yaml)에 있고, `npm run test:os`가 이 구성에서 공격 스위트를 돌려 네트워크 차단과 메모리 폭탄 차단을 검증합니다.
> 설계와 성능 측정은 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)를 참고하세요.

## 실행

```bash
npm test          # 107개 테스트 (보안 회귀, 두 격리 등급 × 로컬·원격 공격 시나리오, API 표면 감사)
npm run test:os   # Docker: 네트워크 없는 샌드박스 호스트에서 공격 스위트 (네트워크·메모리 격리 검증)
npm run bench     # 격리 계층 성능 측정
npm run example   # 방명록 예제 → http://localhost:3000
```

## 한계 (v0.1)

- rate limiter와 예제 세션 저장소는 메모리 기반입니다. 여러 인스턴스로 배포하면 공유 저장소가 필요합니다.
- multipart(파일 업로드)와 CORS는 아직 지원하지 않습니다. 기본 정책은 same-origin만 허용합니다.
- HTML 문맥 검사는 휴리스틱입니다. 주요 위험 문맥은 막지만 완전한 HTML 파서는 아닙니다.
- 아직 외부 보안 감사를 받지 않았습니다.
