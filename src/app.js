import http from 'node:http';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { HttpError } from './errors.js';
import { SafeHtml, safeJsonStringify } from './html.js';
import { validate, toSchema, ValidationError } from './validate.js';
import { Cookies } from './cookies.js';
import { applySecurityHeaders, buildCsp, PROTECTED_HEADERS } from './headers.js';
import { readBody, parseBody, paramsToObject } from './body.js';
import { RateLimiter, positiveInt, checkKeys } from './ratelimit.js';
import { serveStatic } from './static.js';
import { deriveKey, hmac, randomToken, resolveSecret, safeEqual } from './crypto.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const SUPPORTED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const APP_OPTIONS = new Set([
  'env', 'secret', 'allowedHosts', 'authenticate', 'limits', 'rateLimit',
  'csp', 'trustProxy', 'redirectHosts', 'logger', 'onSecurityEvent',
]);
const LIMIT_KEYS = new Set(['body', 'params']);
const ROUTE_OPTIONS = new Set(['public', 'allow', 'body', 'query', 'params', 'csrf', 'rateLimit', 'bodyLimit', 'isolate']);
const ISOLATE_KEYS = new Set(['pool', 'handler', 'ops', 'session']);
const DEFAULT_PARAM = /^[A-Za-z0-9._~-]{1,200}$/;
const DEV_HOST = /^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/;

// ───────────────────────── 경로 파싱 ─────────────────────────

/** 경로 조작(.., %2f, 역슬래시, 널 바이트, 이중 슬래시)을 라우팅 전에 전부 거부 */
function parseTarget(rawUrl, maxParams) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('/') || rawUrl.length > 8192) throw new HttpError(400, 'Bad request target');
  const q = rawUrl.indexOf('?');
  const rawPath = q === -1 ? rawUrl : rawUrl.slice(0, q);
  if (/%2f|%5c|%00/i.test(rawPath) || rawPath.includes('\\')) throw new HttpError(400, 'Bad path');

  const parts = rawPath === '/' ? [] : rawPath.slice(1).split('/');
  if (parts.length && parts[parts.length - 1] === '') parts.pop(); // 끝 슬래시 허용
  const segments = parts.map((p) => {
    let seg;
    try {
      seg = decodeURIComponent(p);
    } catch {
      throw new HttpError(400, 'Bad path encoding');
    }
    if (seg === '' || seg === '.' || seg === '..' || /[\x00-\x1f\x7f]/.test(seg)) throw new HttpError(400, 'Bad path');
    return seg;
  });
  const query = paramsToObject(new URLSearchParams(q === -1 ? '' : rawUrl.slice(q + 1)), maxParams);
  return { segments, query };
}

function compilePath(pattern) {
  if (!pattern.startsWith('/')) throw new Error(`[lootless] route path must start with "/": ${pattern}`);
  const parts = pattern === '/' ? [] : pattern.slice(1).replace(/\/$/, '').split('/');
  parts.forEach((p, i) => {
    if (p === '*' && i !== parts.length - 1) throw new Error(`[lootless] "*" must be the last segment: ${pattern}`);
  });
  const names = parts.filter((p) => p.startsWith(':')).map((p) => p.slice(1));
  return {
    names,
    match(segments) {
      const params = {};
      for (let i = 0; i < parts.length; i++) {
        const p = parts[i];
        if (p === '*') {
          params['*'] = segments.slice(i);
          return params['*'].length ? params : null;
        }
        if (i >= segments.length) return null;
        if (p.startsWith(':')) params[p.slice(1)] = segments[i];
        else if (p !== segments[i]) return null;
      }
      return segments.length === parts.length ? params : null;
    },
  };
}

// ───────────────────────── Context ─────────────────────────

class Context {
  constructor({ app, req, res, requestId, nonce, ip, cookieSecure, rawQuery, rawParams }) {
    this.req = req;
    this.res = res;
    this.app = app;
    this.method = req.method;
    this.requestId = requestId;
    /** CSP nonce. 인라인 <script nonce="${ctx.nonce}">에 사용 */
    this.nonce = nonce;
    this.ip = ip;
    this.user = null;
    /** 검증된 입력만 들어있다. 스키마가 없으면 빈 객체. */
    this.params = {};
    this.query = {};
    this.body = {};
    this.cookies = new Cookies(req, res, app._keys.cookie, cookieSecure);
    /** 검증되지 않은 원본 입력. 이름 그대로 위험하다. */
    this.unsafe = { rawQuery, rawParams, rawBody: undefined, headers: req.headers, setHeader: (n, v) => res.setHeader(n, v) };
  }

  get sent() {
    return this.res.headersSent || this.res.writableEnded;
  }

  status(code) {
    this.res.statusCode = code;
    return this;
  }

  header(name, value) {
    if (PROTECTED_HEADERS.has(name.toLowerCase())) {
      throw new Error(`[lootless] "${name}" is a protected header. Use app options, ctx.cookies, or ctx.unsafe.setHeader().`);
    }
    this.res.setHeader(name, value);
    return this;
  }

  #send(status, type, body) {
    if (this.sent) throw new Error('[lootless] response already sent');
    if (status) this.res.statusCode = status;
    this.res.setHeader('Content-Type', type);
    this.res.setHeader('Content-Length', Buffer.byteLength(body));
    this.res.end(body);
  }

  html(content, status) {
    if (!(content instanceof SafeHtml)) {
      throw new TypeError('[lootless] ctx.html() only accepts html`...` output. Raw strings are not allowed (XSS).');
    }
    this.#send(status, 'text/html; charset=utf-8', content.toString());
  }

  json(data, status) {
    this.#send(status, 'application/json; charset=utf-8', safeJsonStringify(data));
  }

  text(str, status) {
    this.#send(status, 'text/plain; charset=utf-8', String(str));
  }

  /** 상대 경로 또는 redirectHosts에 등록된 호스트로만 리다이렉트 (open redirect 방지) */
  redirect(location, status = 303) {
    const loc = String(location);
    if (/[\x00-\x1f\x7f\\]/.test(loc)) throw new HttpError(400, 'Unsafe redirect target');
    let ok = loc.startsWith('/') && !loc.startsWith('//');
    if (!ok) {
      try {
        const u = new URL(loc);
        ok = (u.protocol === 'https:' || (this.app.dev && u.protocol === 'http:')) && this.app._redirectHosts.has(u.host.toLowerCase());
      } catch {
        ok = false;
      }
    }
    if (!ok) {
      this.app._event('open_redirect_blocked', this, {});
      throw new HttpError(400, 'Unsafe redirect target');
    }
    if (this.sent) throw new Error('[lootless] response already sent');
    this.res.statusCode = status;
    this.res.setHeader('Location', loc);
    this.res.end();
  }

  /** CSRF 토큰을 반환 (필요하면 쿠키도 발급). 폼에는 <input type="hidden" name="_csrf">로 넣는다. */
  csrfToken() {
    const existing = this.cookies.get('csrf');
    if (existing && this.app._csrfValid(existing)) return existing;
    const nonce = randomToken(18);
    const token = `${nonce}.${hmac(this.app._keys.csrf, nonce)}`;
    this.cookies.set('csrf', token, { sameSite: 'Strict' });
    return token;
  }
}

// ───────────────────────── App ─────────────────────────

export class App {
  #routes = [];

  constructor(options = {}) {
    for (const k of Object.keys(options)) {
      if (!APP_OPTIONS.has(k)) throw new Error(`[lootless] unknown app option "${k}" (typos in security config are fatal)`);
    }
    // 기본값은 production: 실수로 개발 모드가 켜지는 일이 없도록
    this.env = options.env ?? process.env.NODE_ENV ?? 'production';
    this.dev = this.env === 'development';
    this.logger = options.logger ?? console;

    const secret = resolveSecret(options.secret, this.dev, this.logger);
    this._keys = { cookie: deriveKey(secret, 'cookie'), csrf: deriveKey(secret, 'csrf') };

    if (!this.dev && !options.allowedHosts?.length) {
      throw new Error('[lootless] `allowedHosts` is required outside development (Host header / DNS rebinding protection).');
    }
    this._allowedHosts = options.allowedHosts ? new Set(options.allowedHosts.map((h) => h.toLowerCase())) : null;
    this._authenticate = options.authenticate ?? null;
    if (options.limits !== undefined) checkKeys('limits', options.limits, LIMIT_KEYS);
    this._limits = { body: 100 * 1024, params: 100, ...options.limits };
    for (const k of LIMIT_KEYS) positiveInt(`limits.${k}`, this._limits[k]);
    if (options.rateLimit !== undefined && options.rateLimit !== false && (typeof options.rateLimit !== 'object' || options.rateLimit === null)) {
      throw new TypeError('[lootless] rateLimit must be an options object or false');
    }
    this._rateLimiter = options.rateLimit === false ? null : new RateLimiter(options.rateLimit);
    this._csp = options.csp ?? {};
    this._trustProxy = options.trustProxy === true;
    this._redirectHosts = new Set((options.redirectHosts ?? []).map((h) => h.toLowerCase()));
    this._onSecurityEvent = options.onSecurityEvent ?? ((e) => this.logger.warn?.(`[lootless:security] ${JSON.stringify(e)}`));
    this.handle = this.handle.bind(this);
  }

  // ── 라우트 등록 ──

  route(method, pattern, options, handler) {
    if (typeof options === 'function') {
      handler = options;
      options = {};
    }
    method = method.toUpperCase();
    if (!SUPPORTED_METHODS.has(method) || method === 'HEAD' || method === 'OPTIONS') throw new Error(`[lootless] unsupported route method ${method}`);
    if (options.isolate !== undefined) handler = this.#isolatedHandler(method, pattern, options, handler);
    if (typeof handler !== 'function') throw new TypeError('[lootless] handler must be a function');
    for (const k of Object.keys(options)) {
      if (!ROUTE_OPTIONS.has(k)) throw new Error(`[lootless] unknown route option "${k}" on ${method} ${pattern}`);
    }
    const where = `${method} ${pattern}`;
    if (options.public !== undefined && options.public !== true) throw new Error(`[lootless] "public" must be true or omitted (${where})`);
    if (options.public && options.allow) throw new Error(`[lootless] a public route cannot have "allow" (${where})`);
    if (!options.public && !this._authenticate) {
      throw new Error(
        `[lootless] ${where} is private (routes are private by default) but no authenticate() is configured. ` +
          'Add { public: true } if this route is meant to be public.',
      );
    }
    if (SAFE_METHODS.has(method) && options.body) throw new Error(`[lootless] ${where} cannot have a body schema`);
    if (options.csrf !== undefined && options.csrf !== false) throw new Error(`[lootless] "csrf" can only be set to false (${where})`);
    if (options.bodyLimit !== undefined) positiveInt(`bodyLimit (${where})`, options.bodyLimit);
    if (options.rateLimit !== undefined && (typeof options.rateLimit !== 'object' || options.rateLimit === null)) {
      throw new TypeError(`[lootless] rateLimit must be an options object (${where})`);
    }
    if (options.allow !== undefined && typeof options.allow !== 'function') throw new TypeError(`[lootless] "allow" must be a function (${where})`);

    const matcher = compilePath(pattern);
    const schemas = {
      params: options.params ? toSchema(options.params) : null,
      query: options.query ? toSchema(options.query) : null,
      body: options.body ? toSchema(options.body) : null,
    };
    const limiter = options.rateLimit ? new RateLimiter(options.rateLimit) : null;
    this.#routes.push({ method, pattern, matcher, options, schemas, limiter, handler });
    return this;
  }

  /** 핸들러를 같은 프로세스가 아니라 사용자 전용 샌드박스에서 실행한다 (src/isolation). */
  #isolatedHandler(method, pattern, options, handler) {
    const where = `${method} ${pattern}`;
    const iso = options.isolate;
    if (handler !== undefined) throw new Error(`[lootless] ${where}: isolated routes run their handler in the sandbox; do not pass a local handler`);
    checkKeys(`isolate (${where})`, iso, ISOLATE_KEYS);
    if (!iso.pool || typeof iso.pool.run !== 'function') throw new TypeError(`[lootless] isolate.pool must be a sandbox pool (${where})`);
    if (typeof iso.handler !== 'string') throw new TypeError(`[lootless] isolate.handler must be the exported handler name (${where})`);
    if (!Array.isArray(iso.ops) || iso.ops.some((o) => typeof o !== 'string')) throw new TypeError(`[lootless] isolate.ops must list broker ops (${where})`);
    if (options.public) throw new Error(`[lootless] isolated routes need an authenticated user (${where})`);
    if (iso.session !== undefined && typeof iso.session !== 'function') throw new TypeError(`[lootless] isolate.session must be a function (${where})`);
    const ops = Object.freeze([...iso.ops]);
    return async (ctx) => {
      if (ctx.user?.id === undefined || ctx.user?.id === null) throw new Error('[lootless] authenticate() must return a user with an id for isolated routes');
      // 기본 격리 단위: 사용자. 한 사용자의 세션들은 같은 샌드박스를 공유해도 "자기 데이터" 범위를 벗어나지 않는다.
      const session = String(iso.session ? iso.session(ctx) : ctx.user.id);
      const value = await iso.pool.run({
        user: ctx.user,
        session,
        handler: iso.handler,
        ops,
        request: { method: ctx.method, params: ctx.params, query: ctx.query, body: ctx.body },
      });
      // 샌드박스의 출력은 신뢰할 수 없는 "데이터"다. 장악된 샌드박스가 HTML을 돌려줄 수 있으므로
      // 절대 HTML로 렌더링하지 않고 항상 JSON(안전 직렬화)으로만 내보낸다.
      ctx.json(value);
    };
  }

  get(p, o, h) { return this.route('GET', p, o, h); }
  post(p, o, h) { return this.route('POST', p, o, h); }
  put(p, o, h) { return this.route('PUT', p, o, h); }
  patch(p, o, h) { return this.route('PATCH', p, o, h); }
  delete(p, o, h) { return this.route('DELETE', p, o, h); }

  /** 정적 파일 제공. 숨김 파일/경로 탈출/심볼릭 링크 탈출 차단. */
  static(prefix, dir) {
    const root = path.resolve(dir);
    const base = prefix.replace(/\/$/, '');
    return this.route('GET', `${base}/*`, { public: true }, (ctx) => serveStatic(ctx, root, ctx.params['*']));
  }

  // ── 내부 유틸 ──

  _csrfValid(token) {
    const dot = token.indexOf('.');
    return dot > 0 && safeEqual(token.slice(dot + 1), hmac(this._keys.csrf, token.slice(0, dot)));
  }

  _event(type, ctxOrReq, detail) {
    try {
      const req = ctxOrReq.req ?? ctxOrReq;
      this._onSecurityEvent({ type, method: req.method, url: String(req.url).slice(0, 200), ip: ctxOrReq.ip, ...detail });
    } catch {
      /* 로깅 실패가 요청을 깨뜨리면 안 됨 */
    }
  }

  #isSecure(req) {
    if (req.socket.encrypted) return true;
    return this._trustProxy && String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() === 'https';
  }

  #clientIp(req) {
    if (this._trustProxy) {
      const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
      // 가장 오른쪽 값 = 신뢰하는 프록시가 직접 본 주소 (왼쪽은 클라이언트가 위조 가능)
      if (xff.length) return xff[xff.length - 1];
    }
    return req.socket.remoteAddress ?? 'unknown';
  }

  #checkHost(req) {
    const host = String(req.headers.host ?? '').toLowerCase();
    const ok = host && (this._allowedHosts ? this._allowedHosts.has(host) : DEV_HOST.test(host));
    if (!ok) {
      this._event('invalid_host', req, { host: host.slice(0, 100) });
      throw new HttpError(400, 'Invalid Host header');
    }
  }

  #checkCsrf(ctx, rawBody) {
    const { req } = ctx;
    const fail = (reason) => {
      this._event('csrf_rejected', ctx, { reason });
      throw new HttpError(403, 'CSRF check failed');
    };
    // 1) Fetch Metadata: 브라우저가 보내주는 교차 사이트 여부
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin' && site !== 'none') fail('cross_site');
    // 2) Origin 헤더가 있으면 반드시 같은 호스트여야 함
    const origin = req.headers.origin;
    if (origin !== undefined) {
      let host = null;
      try {
        host = new URL(origin).host.toLowerCase();
      } catch {
        /* "null" 등 */
      }
      if (host !== String(req.headers.host).toLowerCase()) fail('origin_mismatch');
    }
    // 3) 서명된 double-submit 토큰
    const cookieToken = ctx.cookies.get('csrf');
    const sent = req.headers['x-csrf-token'] ?? (rawBody && typeof rawBody._csrf === 'string' ? rawBody._csrf : undefined);
    if (!cookieToken || !sent || !this._csrfValid(cookieToken) || !safeEqual(cookieToken, sent)) fail('token');
  }

  #match(method, segments) {
    const lookup = method === 'HEAD' ? 'GET' : method;
    const allowed = new Set();
    for (const route of this.#routes) {
      const params = route.matcher.match(segments);
      if (!params) continue;
      if (route.method === lookup) return { route, params };
      allowed.add(route.method);
      if (route.method === 'GET') allowed.add('HEAD');
    }
    return { route: null, allowed: [...allowed] };
  }

  // ── 요청 처리 ──

  async handle(req, res) {
    const requestId = randomUUID();
    const nonce = randomBytes(16).toString('base64');
    const secure = this.#isSecure(req);
    res.setHeader('X-Request-Id', requestId);
    applySecurityHeaders(res, { secure, csp: buildCsp(nonce, this._csp, secure) });

    try {
      if (!SUPPORTED_METHODS.has(req.method)) throw new HttpError(501, 'Method not supported');
      this.#checkHost(req);
      const ip = this.#clientIp(req);
      const target = parseTarget(req.url, this._limits.params);

      if (this._rateLimiter) this.#limit(this._rateLimiter, ip, req, res);

      const { route, params, allowed } = this.#match(req.method, target.segments);
      if (!route) {
        if (!allowed.length) throw new HttpError(404);
        allowed.push('OPTIONS');
        res.setHeader('Allow', allowed.join(', '));
        if (req.method === 'OPTIONS') {
          res.statusCode = 204;
          return res.end();
        }
        throw new HttpError(405);
      }
      if (route.limiter) this.#limit(route.limiter, ip, req, res);

      const ctx = new Context({
        app: this, req, res, requestId, nonce, ip,
        cookieSecure: !this.dev || secure, // 운영에서는 항상 Secure 쿠키
        rawQuery: target.query,
        rawParams: params,
      });
      const unsafeMethod = !SAFE_METHODS.has(req.method);

      // 1. 본문 (크기 제한 + 안전한 파싱)
      let rawBody = {};
      if (unsafeMethod) {
        const buf = await readBody(req, route.options.bodyLimit ?? this._limits.body);
        rawBody = parseBody(buf, req.headers['content-type'], this._limits.params);
      }
      ctx.unsafe.rawBody = rawBody;

      // 2. CSRF (상태 변경 메서드는 기본 적용)
      if (unsafeMethod && route.options.csrf !== false) this.#checkCsrf(ctx, rawBody);

      // 3. 인증/인가 (기본 비공개)
      if (!route.options.public) {
        const user = await this._authenticate(ctx);
        if (user === null || user === undefined || user === false) throw new HttpError(401, 'Authentication required');
        ctx.user = user;
        if (route.options.allow && (await route.options.allow(user, ctx)) !== true) {
          this._event('forbidden', ctx, { route: route.pattern });
          throw new HttpError(403, 'Forbidden');
        }
      }

      // 4. 입력 검증 (검증된 값만 ctx에 들어간다)
      if (route.schemas.params) {
        ctx.params = validate(route.schemas.params, params, { coerce: true });
      } else {
        for (const name of route.matcher.names) {
          if (!DEFAULT_PARAM.test(params[name])) throw new HttpError(404);
        }
        ctx.params = params;
      }
      if (route.schemas.query) ctx.query = validate(route.schemas.query, target.query, { coerce: true });
      if (route.schemas.body) {
        const body = rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? { ...rawBody } : rawBody;
        if (body && typeof body === 'object') delete body._csrf;
        const isForm = String(req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded');
        ctx.body = validate(route.schemas.body, body, { coerce: isForm });
      }

      // 5. 핸들러
      const result = await route.handler(ctx);
      if (ctx.sent) return;
      if (result instanceof SafeHtml) ctx.html(result);
      else if (result === undefined) {
        res.statusCode = 204;
        res.end();
      } else if (typeof result === 'string') {
        throw new TypeError('[lootless] handlers may not return raw strings. Return html`...` or use ctx.text().');
      } else ctx.json(result);
    } catch (err) {
      this.#handleError(err, req, res, requestId);
    }
  }

  #limit(limiter, ip, req, res) {
    const r = limiter.hit(ip);
    if (!r.ok) {
      res.setHeader('Retry-After', String(r.retryAfter));
      this._event('rate_limited', { req, ip }, {});
      throw new HttpError(429, 'Too many requests');
    }
  }

  #handleError(err, req, res, requestId) {
    let status = 500;
    let body;
    if (err instanceof ValidationError) {
      status = 400;
      body = { error: 'invalid_input', issues: err.issues };
    } else if (err instanceof HttpError) {
      status = err.status;
      body = { error: err.expose ? err.message : http.STATUS_CODES[status] };
    } else {
      this.logger.error?.(`[lootless] unhandled error (request ${requestId})`, err);
      // 운영 환경에서는 내부 정보(메시지/스택) 절대 노출 금지
      body = { error: 'Internal Server Error', ...(this.dev ? { detail: String(err?.message ?? err) } : {}) };
    }
    if (res.headersSent) {
      res.destroy();
      return;
    }
    body.requestId = requestId;
    if (status >= 500) res.removeHeader('Set-Cookie');
    if (status === 413) res.setHeader('Connection', 'close');
    const payload = safeJsonStringify(body);
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Length', Buffer.byteLength(payload));
    res.end(payload);
  }

  // ── 서버 ──

  /** 기본 바인딩은 127.0.0.1. 외부 공개는 host를 명시해야 한다. */
  listen(port = 3000, host = '127.0.0.1') {
    const server = http.createServer(
      { requestTimeout: 30_000, headersTimeout: 10_000, maxHeaderSize: 16 * 1024, keepAliveTimeout: 5_000 },
      this.handle,
    );
    server.maxRequestsPerSocket = 1000;
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => resolve(server));
    });
  }
}

export const createApp = (options) => new App(options);
