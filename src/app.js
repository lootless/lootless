import http from 'node:http';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { HttpError, ConfigError, problems as collectProblems, didYouMean } from './errors.js';
import { SafeHtml, safeJsonStringify } from './html.js';
import { validate, toSchema, ValidationError, Schema, s } from './validate.js';
import { Cookies } from './cookies.js';
import { applySecurityHeaders, buildCsp, PROTECTED_HEADERS } from './headers.js';
import { readBody, parseBody, paramsToObject } from './body.js';
import { parseBoundary, parseMultipart, UPLOAD_TYPES } from './multipart.js';
import { compileCors, applyCors, isAllowedOrigin } from './cors.js';
import { RateLimiter, positiveInt, checkKeys, normalizeIp } from './ratelimit.js';
import { serveStatic } from './static.js';
import { endStalled } from './socket-close.js';
import { eventSink } from './events.js';
import { unvalidated } from './unvalidated.js';
import { lockdown } from './lockdown.js';
import { guardEgress, egressInCode } from './egress.js';
import { appPolicy } from './policy.js';
import { secretScanner, redactingLogger } from './secrets.js';
import { hostChecks } from './hostcheck.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { deriveKey, hmac, randomToken, resolveSecret, safeEqual } from './crypto.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
// static files are not checked for secrets, by design (the files are the app's own, and may be large)
const STATIC_HANDLERS = new WeakSet();
// a body already checked whole (ctx.html, ctx.json, ctx.text): the stream guard lets it through as it is
const CHECKED = Symbol('lootless.secrets.checked');
const BLOCKED_BODY = '{"error":"Internal Server Error"}';
// what a blocked 500 keeps of a stopped response's headers: those Lootless sets on every response
const OWN_HEADERS = new Set(['x-request-id', 'content-security-policy', 'content-security-policy-report-only', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'permissions-policy', 'cache-control', 'strict-transport-security']);
const SUPPORTED_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const APP_OPTIONS = new Set([
  'env', 'secret', 'allowedHosts', 'authenticate', 'limits', 'rateLimit',
  'csp', 'cspMode', 'cookieDomain', 'cors', 'trustProxy', 'redirectHosts', 'logger', 'onSecurityEvent', 'lockdown', 'egress', 'secrets', 'hostChecks',
]);
const SECRETS_KEYS = new Set(['values', 'env', 'block']);
const EGRESS_KEYS = new Set(['allow', 'allowMetadata']);
const LOCKDOWN_KEYS = new Set(['strict', 'allowCodeGeneration', 'allowModules']);
const LIMIT_KEYS = new Set(['body', 'params']);
const ROUTE_OPTIONS = new Set(['public', 'allow', 'body', 'query', 'params', 'csrf', 'rateLimit', 'bodyLimit', 'isolate', 'upload']);
const UPLOAD_KEYS = new Set(['types', 'maxFiles', 'maxFileBytes', 'maxFields']);
const ISOLATE_KEYS = new Set(['pool', 'handler', 'ops', 'session', 'fresh']);
const LARGE_BODY = 1024 * 1024;
const DEFAULT_PARAM = /^[A-Za-z0-9._~-]{1,200}$/;
const DEV_HOST = /^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/;

// ───────────────────────── path parsing ─────────────────────────

/** Reject all path manipulation (.., %2f, backslash, null byte, double slash) before routing */
function parseTarget(rawUrl, maxParams) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('/') || rawUrl.length > 8192) throw new HttpError(400, 'Bad request target');
  const q = rawUrl.indexOf('?');
  const rawPath = q === -1 ? rawUrl : rawUrl.slice(0, q);
  if (/%2f|%5c|%00/i.test(rawPath) || rawPath.includes('\\')) throw new HttpError(400, 'Bad path');

  const parts = rawPath === '/' ? [] : rawPath.slice(1).split('/');
  if (parts.length && parts[parts.length - 1] === '') parts.pop(); // allow trailing slash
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
    paramsOf(segments) {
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
    /** CSP nonce. Use for inline <script nonce="${ctx.nonce}"> */
    this.nonce = nonce;
    this.ip = ip;
    this.user = null;
    /** Contains validated input only. Empty object if there is no schema. */
    this.params = {};
    this.query = {};
    this.body = {};
    /** Uploaded files (upload routes only): { field, id, type, size, sha256, clientName, data } */
    this.files = Object.freeze([]);
    this.cookies = new Cookies(req, res, app._keys.cookie, cookieSecure, app._cookieDomain);
    /** Raw, unvalidated input. Dangerous, as the name says. */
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
    if (this.app._leaked(body, this.req, this.res)) {
      // a blockable secret is in the body or headers: send nothing of it (reported as secret_leak)
      status = 500;
      type = 'application/json; charset=utf-8';
      body = '{"error":"Internal Server Error"}';
    }
    if (status) this.res.statusCode = status;
    // 204 and 304 have no body (RFC 9110): sending one with a Content-Length confuses clients and proxies
    if (this.res.statusCode === 204 || this.res.statusCode === 304) {
      this.res[CHECKED] = true;
      this.res.end();
      return;
    }
    this.res.setHeader('Content-Type', type);
    this.res.setHeader('Content-Length', Buffer.byteLength(body));
    this.res[CHECKED] = true;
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

  /** Redirect only to relative paths or hosts listed in redirectHosts (prevents open redirect) */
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
    if (this.app._leaked('', this.req, this.res)) {
      this.res.statusCode = 500;
      this.res.setHeader('Content-Type', 'application/json; charset=utf-8');
      this.res[CHECKED] = true;
      this.res.end('{"error":"Internal Server Error"}');
      return;
    }
    this.res[CHECKED] = true;
    this.res.end();
  }

  /**
   * The signed-in user on a public route, or null: runs authenticate() on demand (private routes already set ctx.user).
   * For pages that show a sign-in form to visitors and content to users.
   */
  async authenticate() {
    if (this.user !== null) return this.user;
    const user = this.app._authenticate ? await this.app._authenticate(this) : null;
    this.user = user ? user : null; // null, undefined, false, 0, '' are no user
    return this.user;
  }

  /** Return the CSRF token (issuing the cookie if needed). Put it in forms as <input type="hidden" name="_csrf">. */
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
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      throw new ConfigError('createApp', [{ message: 'createApp() takes an options object', fix: "createApp({ secret: process.env.APP_SECRET, allowedHosts: ['example.com'] })" }]);
    }
    // Every problem is collected and thrown once, each with a fix: strict defaults should cost one restart, not one per setting
    const problems = collectProblems('createApp');
    for (const k of Object.keys(options)) {
      if (!APP_OPTIONS.has(k)) {
        const near = didYouMean(k, APP_OPTIONS);
        problems.add(`unknown app option "${k}" (typos in security config are fatal)`, near ? `did you mean "${near}"?` : `known options: ${[...APP_OPTIONS].join(', ')}`);
      }
    }
    // Default is production, so dev mode is never enabled by accident
    this.env = options.env ?? process.env.NODE_ENV ?? 'production';
    // env in code wins over NODE_ENV: development written there and production in the environment is a development
    // build deployed (error details in responses, lockdown and egress only reporting)
    if (options.env !== undefined && options.env !== 'production' && process.env.NODE_ENV === 'production') {
      problems.add(`env: '${String(options.env).slice(0, 20)}' in code, but NODE_ENV=production`, 'remove env from createApp and set NODE_ENV where the app runs (NODE_ENV=development on your own machine)');
    }
    this.dev = this.env === 'development';
    this.logger = options.logger ?? console;
    // a missing secret or host list on a developer's machine usually means NODE_ENV was never set
    const local = options.env === undefined && process.env.NODE_ENV === undefined ? '\non your own machine: run with NODE_ENV=development' : '';

    const secret = problems.check(() => resolveSecret(options.secret, this.dev, this.logger), (m) =>
      (m.includes('at least') ? 'use a longer value' : 'secret: process.env.APP_SECRET') +
      `\ngenerate one: node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"` +
      (m.includes('required') ? local : ''),
    ).value;
    this._secretsPlan = problems.check(() => secretsPlan(options.secrets, this.env), 'secrets: true, false, or { values: [...], env: true, block: false }').value;
    if (options.hostChecks !== undefined && typeof options.hostChecks !== 'boolean') problems.add('hostChecks must be a boolean', 'hostChecks: true (or false)');
    this._hostChecks = options.hostChecks ?? !LOCAL_ENVS.has(this.env);
    this._leaks = null;

    let hosts = options.allowedHosts;
    if (hosts !== undefined && (!Array.isArray(hosts) || hosts.some((h) => typeof h !== 'string' || !h))) {
      problems.add('`allowedHosts` must be an array of host names', "allowedHosts: ['example.com', 'www.example.com']");
      hosts = undefined;
    } else if (!this.dev && !hosts?.length) {
      problems.add(
        '`allowedHosts` is required outside development (Host header / DNS rebinding protection).',
        `allowedHosts: ['example.com']   (the names clients use to reach the app; add ':port' for a non-default port)${local}`,
      );
    }
    this._allowedHosts = hosts?.length ? new Set(hosts.map((h) => h.toLowerCase())) : null;
    if (options.authenticate !== undefined && typeof options.authenticate !== 'function') problems.add('authenticate must be a function', 'authenticate: async (ctx) => user or null');
    this._authenticate = options.authenticate ?? null;
    this._limits = { body: 100 * 1024, params: 100 };
    if (options.limits !== undefined && problems.check(() => checkKeys('limits', options.limits, LIMIT_KEYS), `limits: { ${[...LIMIT_KEYS].join(', ')} }`).ok) {
      Object.assign(this._limits, options.limits);
    }
    for (const k of LIMIT_KEYS) problems.check(() => positiveInt(`limits.${k}`, this._limits[k]), `limits: { ${k}: ${k === 'body' ? '1024 * 1024' : '100'} }`);
    if (options.rateLimit !== undefined && options.rateLimit !== false && (typeof options.rateLimit !== 'object' || options.rateLimit === null)) {
      problems.add('rateLimit must be an options object or false', 'rateLimit: { windowMs: 60_000, max: 300 } (or false behind a limiter of your own)');
    } else if (options.rateLimit !== false) {
      this._rateLimiter = problems.check(() => new RateLimiter(options.rateLimit, { scope: 'app' }), 'rateLimit: { windowMs: 60_000, max: 300, maxKeys: 100_000 } (and a shared store: store: { increment(key, windowMs) })').value ?? null;
    }
    this._rateLimiter ??= null;
    this._csp = options.csp ?? {};
    if (options.cspMode !== undefined && options.cspMode !== 'enforce' && options.cspMode !== 'report-only') {
      problems.add("cspMode must be 'enforce' or 'report-only'", "cspMode: 'enforce'");
    }
    this._cspReportOnly = options.cspMode === 'report-only';
    this._cors = problems.check(() => compileCors(options.cors, this.dev), "cors: { origins: ['https://app.example.com'], credentials: true }").value;
    this._cookieDomain = null;
    if (options.cookieDomain !== undefined) {
      const d = String(options.cookieDomain).toLowerCase();
      if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) problems.add('cookieDomain must be a bare domain like "example.com"', "cookieDomain: 'example.com'");
      else {
        // Every allowed host must be the domain itself or one of its subdomains, so cookies never go to a foreign domain.
        for (const h of this._allowedHosts ?? []) {
          const host = h.replace(/:\d+$/, '');
          if (host !== d && !host.endsWith(`.${d}`)) problems.add(`cookieDomain "${d}" does not cover allowed host "${h}"`, 'remove that host from allowedHosts, or use a cookieDomain both share');
        }
        this._cookieDomain = d;
      }
    }
    this._lockdown = problems.check(() => lockdownPlan(options.lockdown, this.env), 'lockdown: true, false, or { strict: true, allowCodeGeneration, allowModules: [...] }').value;
    this._egress = problems.check(() => egressPlan(options.egress, this.env), "egress: true, false, or { allow: ['api.example.com'], allowMetadata: false }").value;
    for (const k of ['logger', 'onSecurityEvent']) {
      if (options[k] !== undefined && (k === 'logger' ? options[k] === null || typeof options[k] !== 'object' : typeof options[k] !== 'function')) {
        problems.add(`${k} must be ${k === 'logger' ? 'an object with warn/error methods' : 'a function'}`, k === 'logger' ? 'logger: console' : 'onSecurityEvent: (event) => { ... }');
      }
    }
    if (options.redirectHosts !== undefined && (!Array.isArray(options.redirectHosts) || options.redirectHosts.some((h) => typeof h !== 'string'))) {
      problems.add('redirectHosts must be an array of host names', "redirectHosts: ['accounts.example.com']");
    }
    problems.done();

    this._keys = { cookie: deriveKey(secret, 'cookie'), csrf: deriveKey(secret, 'csrf') };
    // the app's own key material, for the leak check (src/secrets.js)
    this._ownSecrets = [{ name: 'app secret', value: secret }, { name: 'cookie key', value: this._keys.cookie }, { name: 'csrf key', value: this._keys.csrf }];
    if (this._cspReportOnly) this.logger.warn?.('[lootless] CSP is in report-only mode: violations are reported, not blocked. Use only while migrating.');
    this._trustProxy = options.trustProxy === true;
    this._redirectHosts = new Set((options.redirectHosts ?? []).map((h) => h.toLowerCase()));
    this._onSecurityEvent = eventSink(options.onSecurityEvent ?? ((e) => this.logger.warn?.(`[lootless:security] ${JSON.stringify(e)}`)));
    const handle = this.handle.bind(this);
    // the request in progress, so an outbound connection refused by egress is reported with the request that caused it
    this.handle = (req, res) => {
      this._activate(); // a server of its own (createServer(app.handle)) never calls listen()
      return requestScope.run({ app: this, req }, handle, req, res);
    };
  }

  // ── Route registration ──

  route(method, pattern, options, handler) {
    if (typeof options === 'function') {
      handler = options;
      options = {};
    }
    method = String(method).toUpperCase();
    const where = `${method} ${pattern}`;
    const call = `app.route('${method}', '${pattern}', `;
    // As in createApp: every problem of this route at once, each with its fix
    const problems = collectProblems(where);
    if (!SUPPORTED_METHODS.has(method) || method === 'HEAD' || method === 'OPTIONS') problems.add(`unsupported route method ${method}`, 'GET, POST, PUT, PATCH, or DELETE (HEAD and OPTIONS are answered for you)');
    if (options === null || typeof options !== 'object' || Array.isArray(options)) {
      problems.add(`route options must be an object (${where})`, `${call}{ public: true }, handler)`);
      problems.done();
    }
    if (options.isolate !== undefined) {
      const isolated = problems.check(() => this.#isolatedHandler(method, pattern, options, handler));
      handler = isolated.ok ? isolated.value : () => {};
    }
    if (typeof handler !== 'function') problems.add(`handler must be a function (${where})`, `${call}{ ... }, async (ctx) => { ... })`);
    for (const k of Object.keys(options)) {
      if (!ROUTE_OPTIONS.has(k)) {
        const near = didYouMean(k, ROUTE_OPTIONS);
        problems.add(`unknown route option "${k}" on ${where}`, near ? `did you mean "${near}"?` : `known route options: ${[...ROUTE_OPTIONS].join(', ')}`);
      }
    }
    if (options.public !== undefined && options.public !== true) problems.add(`"public" must be true or omitted (${where})`, 'public: true, or leave it out for a private route');
    if (options.public && options.allow) problems.add(`a public route cannot have "allow" (${where})`, 'remove public: true (allow runs for signed-in users), or remove allow');
    if (options.public !== true && !this._authenticate) {
      problems.add(
        `${where} is private (routes are private by default) but no authenticate() is configured. ` +
          'Add { public: true } if this route is meant to be public.',
        `${call}{ public: true }, handler)   if anyone may call it\nor createApp({ authenticate: async (ctx) => user or null, ... })   to sign users in`,
      );
    }
    if (SAFE_METHODS.has(method) && options.body) problems.add(`${where} cannot have a body schema`, 'use query: { ... } for GET input, or make the route POST');
    let upload = null;
    if (options.upload !== undefined) {
      const checked = problems.check(() => {
        if (SAFE_METHODS.has(method)) throw new Error(`[lootless] ${where}: uploads need POST/PUT/PATCH`);
        checkKeys(`upload (${where})`, options.upload, UPLOAD_KEYS);
        const { types, maxFiles = 1, maxFileBytes = 5 * 2 ** 20, maxFields = 50 } = options.upload;
        if (!Array.isArray(types) || types.length === 0) throw new TypeError(`[lootless] upload.types must list allowed file types (${where})`);
        for (const t of types) if (!UPLOAD_TYPES.has(t)) throw new Error(`[lootless] upload type "${t}" is not supported (${where}); supported: ${[...UPLOAD_TYPES].join(', ')}`);
        return Object.freeze({
          types: new Set(types),
          maxFiles: positiveInt(`upload.maxFiles (${where})`, maxFiles),
          maxFileBytes: positiveInt(`upload.maxFileBytes (${where})`, maxFileBytes),
          maxFields: positiveInt(`upload.maxFields (${where})`, maxFields),
        });
      }, `upload: { types: ['${[...UPLOAD_TYPES][0]}'], maxFiles: 1, maxFileBytes: 5 * 2 ** 20 }`);
      upload = checked.value ?? null;
    }
    if (options.csrf !== undefined && options.csrf !== false) problems.add(`"csrf" can only be set to false (${where})`, 'csrf: false (only for routes called by other servers, never by browsers), or leave it out');
    if (options.bodyLimit !== undefined) problems.check(() => positiveInt(`bodyLimit (${where})`, options.bodyLimit), 'bodyLimit: 1024 * 1024');
    let limiter = null;
    if (options.rateLimit !== undefined && (typeof options.rateLimit !== 'object' || options.rateLimit === null)) {
      problems.add(`rateLimit must be an options object (${where})`, 'rateLimit: { windowMs: 60_000, max: 10 }');
    } else if (options.rateLimit) {
      limiter = problems.check(() => new RateLimiter(options.rateLimit, { scope: `route ${where}` }), 'rateLimit: { windowMs: 60_000, max: 10 }').value ?? null;
    }
    if (options.allow !== undefined && typeof options.allow !== 'function') problems.add(`"allow" must be a function (${where})`, 'allow: (user, ctx) => user.isAdmin');
    const matcher = problems.check(() => compilePath(pattern), "a path such as '/users/:id' or '/files/*'").value;
    const schemas = problems.check(() => ({
      params: options.params ? toSchema(options.params) : null,
      // Query strings carry tracking parameters (utm_*, fbclid, gclid) that apps never declare. Undeclared query keys
      // are dropped (they never reach the handler) instead of rejected; duplicates of declared keys are still rejected.
      // Bodies keep rejecting unknown fields (mass assignment).
      query: options.query ? (options.query instanceof Schema ? options.query : s.object(options.query, { unknown: 'strip' })) : null,
      body: options.body ? toSchema(options.body) : null,
    }), "a schema such as { id: s.string() } or s.object({ ... })").value;
    problems.done();

    // Wildcard routes are tried after every other route, whatever the registration order: app.static('/', dir) registered
    // first used to hide every route after it (404), silently.
    const entry = { method, pattern, matcher, options, schemas, limiter, handler, upload, wildcard: pattern.split('/').includes('*') };
    const firstWildcard = entry.wildcard ? -1 : this.#routes.findIndex((r) => r.wildcard);
    if (firstWildcard === -1) this.#routes.push(entry);
    else this.#routes.splice(firstWildcard, 0, entry);
    return this;
  }

  /** Run the handler in a per-user sandbox instead of the same process (src/isolation). */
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
    if (iso.fresh !== undefined && typeof iso.fresh !== 'boolean') throw new TypeError(`[lootless] isolate.fresh must be a boolean (${where})`);
    if (iso.fresh && iso.session) throw new Error(`[lootless] isolate.fresh and isolate.session cannot be combined (${where})`);
    // Every granted op must exist (catches typos) and GET/HEAD routes may only hold read ops: code running in a
    // read route (including a stored second-order payload) then has no write channel to move data through.
    for (const op of iso.ops) {
      const access = typeof iso.pool.accessOf === 'function' ? iso.pool.accessOf(op) : undefined;
      if (access === undefined) throw new Error(`[lootless] ${where}: unknown broker op "${op}" (define broker ops before routes)`);
      if (SAFE_METHODS.has(method) && access !== 'read') throw new Error(`[lootless] ${where}: ${method} routes may only be granted read ops ("${op}" is ${access})`);
    }
    iso.pool.expectHandler?.(iso.handler, where); // the wasm pool reports a handler the file does not define
    const ops = Object.freeze([...iso.ops]);
    return async (ctx) => {
      if (ctx.user?.id === undefined || ctx.user?.id === null) throw new Error('[lootless] authenticate() must return a user with an id for isolated routes');
      // Default isolation unit: user. fresh: a disposable sandbox per request, so a payload that runs while
      // processing data written by another user (second-order) cannot persist into this user's later requests.
      const session = iso.fresh ? `fresh:${randomUUID()}` : String(iso.session ? iso.session(ctx) : ctx.user.id);
      let value;
      try {
        value = await iso.pool.run({
          user: ctx.user,
          session,
          handler: iso.handler,
          ops,
          request: {
            method: ctx.method,
            params: ctx.params,
            query: ctx.query,
            body: ctx.body,
            files: ctx.files.map(({ data, ...meta }) => ({ ...meta, base64: data.toString('base64') })),
          },
        });
      } finally {
        if (iso.fresh) iso.pool.release(session);
      }
      // Sandbox output is untrusted "data". A compromised sandbox may return HTML, so
      // never render it as HTML; always emit it as JSON (safe serialization) only.
      ctx.json(value);
    };
  }

  get(p, o, h) { return this.route('GET', p, o, h); }
  post(p, o, h) { return this.route('POST', p, o, h); }
  put(p, o, h) { return this.route('PUT', p, o, h); }
  patch(p, o, h) { return this.route('PATCH', p, o, h); }
  delete(p, o, h) { return this.route('DELETE', p, o, h); }

  /** Serve static files. Blocks hidden files, path escape and symlink escape. */
  static(prefix, dir) {
    const root = path.resolve(dir);
    const base = prefix.replace(/\/$/, '');
    const handler = (ctx) => serveStatic(ctx, root, ctx.params['*']);
    STATIC_HANDLERS.add(handler);
    return this.route('GET', `${base}/*`, { public: true }, handler);
  }

  // ── Internal utilities ──

  _csrfValid(token) {
    const dot = token.indexOf('.');
    return dot > 0 && safeEqual(token.slice(dot + 1), hmac(this._keys.csrf, token.slice(0, dot)));
  }

  /**
   * Checks a response body and its headers for the app's secrets. Every hit is reported (secret_leak, with the secret's
   * name and the request URL redacted). Returns true only when blocking is on and the secret is one nobody can guess
   * (the app's key, secrets.values): the caller then sends a bare 500, and the headers that carried it are removed.
   */
  _leaked(body, req, res) {
    this._activate();
    if (!this._leaks) return false;
    const { scanner, block } = this._leaks;
    let hit = scanner.find(typeof body === 'string' ? body : String(body ?? ''));
    const badHeaders = [];
    let badMessage = false;
    if (res) {
      // names as well as values, and the status line's text
      for (const [name, value] of Object.entries(res.getHeaders())) {
        const h = scanner.find(`${name}\n${[].concat(value).join('\n')}`);
        if (!h) continue;
        badHeaders.push(name);
        if (!hit || (h.blockable && !hit.blockable)) hit = h;
      }
      const h = res.statusMessage ? scanner.find(String(res.statusMessage)) : null;
      if (h) {
        badMessage = true;
        if (!hit || (h.blockable && !hit.blockable)) hit = h;
      }
    }
    if (!hit) return false;
    this.#reportLeak(hit, req);
    if (!block || !hit.blockable) return false;
    for (const name of badHeaders) res.removeHeader(name);
    if (badMessage) res.statusMessage = undefined;
    res?.removeHeader('Set-Cookie');
    return true;
  }

  #reportLeak(hit, req) {
    try {
      this._onSecurityEvent({ type: 'secret_leak', method: req?.method, url: req ? this._leaks.scanner.redact(String(req.url)).slice(0, 200) : '', ip: req ? this.#clientIp(req) : undefined, secret: hit.name });
    } catch {
      /* a logging failure must not break the request */
    }
  }

  /**
   * Checks what a handler writes to res itself (res.write, res.end, a stream piped to res) as it is written, with
   * bounded memory (src/secrets.js streamMatcher): the end of each write waits for the next one or the next turn of
   * the event loop. The status line and headers are checked where they are written (writeHead, which Node also calls
   * for the first write), and so are trailers and early hints. Reported once per response. A blockable secret with
   * blocking on: before the head is written, the response becomes a bare 500; after, the connection is closed before
   * the chunk that holds it. Writes after that are dropped, with their callbacks called (an error for write), so a
   * handler waiting on them does not wait forever.
   */
  #guardStream(req, res) {
    const { block, scanner } = this._leaks;
    const matcher = scanner.stream({ hold: block });
    const { write, end, writeHead, addTrailers, writeEarlyHints } = res;
    let reported = false;
    let stopped = false;
    let ended = false;
    let flushing = null;
    let pushed = 0; // bytes the handler has written
    let sent = 0; // bytes passed on to Node
    const waiting = []; // { at, cb }: a write's callback, called once its last byte is passed on
    const destroyed = () => Object.assign(new Error('[lootless] the response was stopped: it carried a secret'), { code: 'ERR_STREAM_DESTROYED' });
    const later = (cb, err) => typeof cb === 'function' && process.nextTick(cb, err);
    const failWaiting = () => {
      for (const w of waiting.splice(0)) later(w.cb, destroyed());
    };
    // a blockable hit when blocking: report it (once) and say whether to stop
    const blocks = (hit) => {
      if (!hit) return false;
      if (!reported) this.#reportLeak(hit, req);
      reported = true;
      return block && hit.blockable;
    };
    // header names and values (a name can carry a secret as well as a value)
    const scan = (pairs) => {
      let hit = null;
      for (const [name, value] of pairs) {
        const h = scanner.find(`${name}\n${[].concat(value ?? '').join('\n')}`);
        if (h && (!hit || (h.blockable && !hit.blockable))) hit = h;
      }
      return hit;
    };
    const pairsOf = (headers) => (!headers ? [] : Array.isArray(headers) ? headers.flatMap((h, i, a) => (Array.isArray(h) ? [h] : i % 2 === 0 ? [[h, a[i + 1]]] : [])) : Object.entries(headers));
    // the response stops here: a bare 500 if its head is not written yet, otherwise the connection closes
    const stop = () => {
      stopped = true;
      if (flushing) clearImmediate(flushing);
      failWaiting();
      if (res.headersSent) {
        res.destroy();
        return;
      }
      for (const name of res.getHeaderNames()) if (!OWN_HEADERS.has(name) || scan([[name, res.getHeader(name)]])) res.removeHeader(name);
      res.statusCode = 500;
      res.statusMessage = 'Internal Server Error';
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Length', Buffer.byteLength(BLOCKED_BODY));
      end.call(res, BLOCKED_BODY);
    };
    // writes the head through the patched writeHead if it is not written yet; false if that stopped the response
    const head = () => {
      if (!res.headersSent) res.writeHead(res.statusCode);
      return !stopped;
    };
    // passes bytes on to Node; the callbacks of writes now wholly passed on run when Node is done with them
    const pass = (bytes) => {
      sent += bytes.length;
      const done = [];
      while (waiting.length && waiting[0].at <= sent) done.push(waiting.shift().cb);
      return write.call(res, bytes, done.length ? (err) => { for (const cb of done) cb(err); } : undefined);
    };
    const flush = () => {
      flushing = null;
      if (stopped || ended || res.destroyed) return;
      const { send } = matcher.flush();
      if (send.length || waiting.length) pass(send);
    };
    res.writeHead = function (status, ...rest) {
      // Node's own end() writes the 500's head through here after a stop; a body already checked whole passes
      if (stopped || this[CHECKED]) return writeHead.call(this, status, ...rest);
      const message = typeof rest[0] === 'string' ? rest[0] : this.statusMessage;
      const headers = typeof rest[0] === 'string' ? rest[1] : rest[0];
      if (blocks(scan([...Object.entries(this.getHeaders()), ...pairsOf(headers), ['', message ?? '']]))) {
        stop();
        return this;
      }
      return writeHead.call(this, status, ...rest);
    };
    res.addTrailers = function (headers) {
      if (stopped) return;
      if (blocks(scan(pairsOf(headers)))) return; // dropped: they would go out after the body, past any stop
      return addTrailers.call(this, headers);
    };
    if (typeof writeEarlyHints === 'function') {
      res.writeEarlyHints = function (hints, cb) {
        if (stopped || blocks(scan(pairsOf(hints)))) return later(cb);
        return writeEarlyHints.call(this, hints, cb);
      };
    }
    const bytes = (chunk, encoding) => (typeof chunk === 'string' ? Buffer.from(chunk, typeof encoding === 'string' ? encoding : 'utf8') : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    const checkable = (chunk) => typeof chunk === 'string' || chunk instanceof Uint8Array;
    res.write = function (chunk, encoding, callback) {
      const cb = typeof encoding === 'function' ? encoding : callback;
      if (stopped) {
        later(cb, destroyed());
        return true; // nothing waits for a 'drain' that will not come
      }
      // Node reports what it refuses: a write after end, to a closed connection, of a value that is not a chunk
      if (ended || this.destroyed || !checkable(chunk)) return write.call(this, chunk, encoding, callback);
      const data = bytes(chunk, encoding);
      // the first write fixes the head, as in Node (it does not wait for the bytes held back)
      if (!head()) {
        later(cb, destroyed());
        return true;
      }
      const { hit, send } = matcher.push(data);
      if (blocks(hit)) {
        stop();
        later(cb, destroyed());
        return true;
      }
      pushed += data.length;
      if (typeof cb === 'function') waiting.push({ at: pushed, cb });
      if (sent + send.length < pushed) flushing ??= setImmediate(flush);
      if (!send.length) return !this.writableNeedDrain;
      return pass(send);
    };
    res.end = function (chunk, encoding, callback) {
      if (typeof chunk === 'function') [chunk, encoding, callback] = [undefined, undefined, chunk];
      else if (typeof encoding === 'function') [encoding, callback] = [undefined, encoding];
      if (stopped) {
        later(callback);
        return this;
      }
      if (ended || this[CHECKED]) {
        ended = true;
        return end.call(this, chunk, encoding, callback);
      }
      let last = Buffer.alloc(0);
      if (chunk !== undefined && chunk !== null) {
        if (!checkable(chunk)) return end.call(this, chunk, encoding, callback);
        const data = bytes(chunk, encoding);
        const { hit, send } = matcher.push(data);
        if (blocks(hit)) {
          stop();
          later(callback);
          return this;
        }
        pushed += data.length;
        last = send;
      }
      const rest = Buffer.concat([last, matcher.flush().send]);
      // a body ended in one call gets its length, as Node gives it
      if (!this.headersSent && sent === 0 && !this.hasHeader('content-length') && !this.hasHeader('transfer-encoding')) this.setHeader('Content-Length', rest.length);
      if (!head()) {
        later(callback);
        return this;
      }
      ended = true;
      if (flushing) clearImmediate(flushing);
      sent += rest.length;
      const done = waiting.splice(0).map((w) => w.cb);
      const finish = done.length ? (err) => { for (const cb of done) cb(err); if (typeof callback === 'function') callback(err); } : callback;
      return rest.length ? end.call(this, rest, finish) : end.call(this, finish);
    };
  }

  /** Secrets and host checks start with listen(), or with the first request when the app runs in a server of its own. */
  _activate() {
    if (this._activated) return;
    this._activated = true;
    if (this._secretsPlan) {
      const scanner = secretScanner({ secrets: [...this._ownSecrets, ...this._secretsPlan.values.map((value, i) => ({ name: `secrets.values[${i}]`, value }))], fromEnv: this._secretsPlan.env });
      this._leaks = { scanner, block: this._secretsPlan.block };
      this.logger = redactingLogger(this.logger, scanner);
    }
    // what the machine lets a bug in Node itself do (src/hostcheck.js): reported, once per process
    if (this._hostChecks && !hostChecksReported) {
      hostChecksReported = true;
      for (const f of hostChecks()) this.logger[f.level === 'warn' ? 'warn' : 'info']?.(`[lootless] host: ${f.message}`);
    }
  }

  _egressRefused({ host, address, port, reason }, req) {
    try {
      this._onSecurityEvent({ type: 'egress_refused', method: req?.method, url: req ? String(req.url).slice(0, 200) : '', ip: req ? this.#clientIp(req) : undefined, host: String(host).slice(0, 255), address, port, reason });
    } catch {
      /* a logging failure must not break the request */
    }
  }

  _event(type, ctxOrReq, detail) {
    try {
      const req = ctxOrReq.req ?? ctxOrReq;
      this._onSecurityEvent({ type, method: req.method, url: String(req.url).slice(0, 200), ip: ctxOrReq.ip, ...detail });
    } catch {
      /* a logging failure must not break the request */
    }
  }

  #isSecure(req) {
    if (req.socket.encrypted) return true;
    return this._trustProxy && String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() === 'https';
  }

  #clientIp(req) {
    if (this._trustProxy) {
      const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
      // Rightmost value = address seen directly by the trusted proxy (values to the left can be forged by the client).
      // Proxies such as IIS/ARR append a port ("1.2.3.4:5678"), which gave every connection its own rate-limit key.
      const ip = xff.length ? normalizeIp(xff[xff.length - 1]) : null;
      if (ip) return ip;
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
    // 1) Fetch Metadata: cross-site signal sent by the browser
    const site = req.headers['sec-fetch-site'];
    const origin = req.headers.origin;
    // An origin explicitly listed in cors.origins may make cross-site requests; the signed token is still required.
    const corsAllowed = this._cors && !this._cors.any && isAllowedOrigin(this._cors, origin);
    if (site && site !== 'same-origin' && site !== 'none' && !corsAllowed) fail('cross_site');
    // 2) If an Origin header is present, it must be the same host
    if (origin !== undefined && !corsAllowed) {
      let host = null;
      try {
        host = new URL(origin).host.toLowerCase();
      } catch {
        /* "null", etc. */
      }
      if (host !== String(req.headers.host).toLowerCase()) fail('origin_mismatch');
    }
    // 3) Signed double-submit token
    const cookieToken = ctx.cookies.get('csrf');
    const sent = req.headers['x-csrf-token'] ?? (rawBody && typeof rawBody._csrf === 'string' ? rawBody._csrf : undefined);
    if (!cookieToken || !sent || !this._csrfValid(cookieToken) || !safeEqual(cookieToken, sent)) fail('token');
  }

  #match(method, segments) {
    const lookup = method === 'HEAD' ? 'GET' : method;
    const allowed = new Set();
    for (const route of this.#routes) {
      const params = route.matcher.paramsOf(segments);
      if (!params) continue;
      if (route.method === lookup) return { route, params };
      allowed.add(route.method);
      if (route.method === 'GET') allowed.add('HEAD');
    }
    return { route: null, allowed: [...allowed] };
  }

  // ── Request handling ──

  async handle(req, res) {
    const requestId = randomUUID();
    const nonce = randomBytes(16).toString('base64');
    const secure = this.#isSecure(req);
    res.setHeader('X-Request-Id', requestId);
    applySecurityHeaders(res, { secure, csp: buildCsp(nonce, this._csp, secure), reportOnly: this._cspReportOnly });

    try {
      // first, so that requests refused below count too (each is an event: a flood of them filled the log unlimited)
      const ip = this.#clientIp(req);
      if (this._rateLimiter) {
        const waiting = this.#limit(this._rateLimiter, ip, req, res);
        if (waiting) await waiting;
      }
      if (!SUPPORTED_METHODS.has(req.method)) throw new HttpError(501, 'Method not supported');
      this.#checkHost(req);
      const target = parseTarget(req.url, this._limits.params);

      if (applyCors(this._cors, req, res)) return; // preflight answered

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
      if (route.limiter) {
        const waiting = this.#limit(route.limiter, ip, req, res);
        if (waiting) await waiting;
      }

      const ctx = new Context({
        app: this, req, res, requestId, nonce, ip,
        cookieSecure: !this.dev || secure, // always Secure cookies in production
        rawQuery: target.query,
        rawParams: params,
      });
      const unsafeMethod = !SAFE_METHODS.has(req.method);

      // Authentication/authorization (private by default)
      const authorize = async () => {
        if (route.options.public) return;
        const user = await this._authenticate(ctx);
        if (!user) throw new HttpError(401, 'Authentication required'); // null, undefined, false, 0, '' are no user
        ctx.user = user;
        if (route.options.allow && (await route.options.allow(user, ctx)) !== true) {
          this._event('forbidden', ctx, { route: route.pattern });
          throw new HttpError(403, 'Forbidden');
        }
      };
      // Upload bodies are large: authenticate before reading them, so anonymous clients cannot make the server buffer
      // megabytes per request (found by an internal audit, 2026-12-18). authenticate() then sees no body for these routes.
      // The same for a route whose bodyLimit is raised, or an app whose limits.body is: parsing what anyone sends would
      // hold up the others.
      const authorizeFirst = Boolean(route.upload) || (route.options.bodyLimit ?? 0) > this._limits.body || (route.options.bodyLimit ?? this._limits.body) > LARGE_BODY;
      if (authorizeFirst) await authorize();

      // 1. Body (size limit + safe parsing)
      let rawBody = {};
      if (unsafeMethod) {
        if (route.upload) {
          const u = route.upload;
          const boundary = parseBoundary(req.headers['content-type']); // before reading: wrong type → 415 early
          const buf = await readBody(req, route.options.bodyLimit ?? u.maxFiles * u.maxFileBytes + 64 * 1024);
          const parsed = parseMultipart(buf, boundary, u);
          rawBody = parsed.fields;
          ctx.files = parsed.files;
        } else {
          const buf = await readBody(req, route.options.bodyLimit ?? this._limits.body);
          rawBody = parseBody(buf, req.headers['content-type'], this._limits.params);
        }
      }
      ctx.unsafe.rawBody = rawBody;

      // 2. CSRF (applied by default to state-changing methods)
      if (unsafeMethod && route.options.csrf !== false) this.#checkCsrf(ctx, rawBody);

      // 3. Authentication/authorization (routes with large bodies did this before reading them)
      if (!authorizeFirst) await authorize();

      // 4. Input validation (only validated values go into ctx)
      if (route.schemas.params) {
        ctx.params = validate(route.schemas.params, params, { coerce: true });
      } else {
        for (const name of route.matcher.names) {
          if (!DEFAULT_PARAM.test(params[name])) throw new HttpError(404);
        }
        // the segments of a wildcard as well (static files check their own names: spaces and accents are fine there)
        if (params['*'] && !STATIC_HANDLERS.has(route.handler) && !params['*'].every((seg) => DEFAULT_PARAM.test(seg))) throw new HttpError(404);
        ctx.params = params;
      }
      if (route.schemas.query) ctx.query = validate(route.schemas.query, target.query, { coerce: true });
      if (route.schemas.body) {
        const body = rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? { ...rawBody } : rawBody;
        if (body && typeof body === 'object') delete body._csrf;
        const isForm = Boolean(route.upload) || String(req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase() === 'application/x-www-form-urlencoded';
        ctx.body = validate(route.schemas.body, body, { coerce: isForm });
      }
      // development: reading a field of input the route never validated says which schema to add (src/unvalidated.js).
      // Not for isolated routes, whose input is copied to the sandbox.
      if (this.dev && !route.options.isolate) {
        const warn = (line) => this.logger.warn?.(line);
        route.warned ??= new Set();
        if (!route.schemas.query) ctx.query = unvalidated({ kind: 'query', route, raw: target.query, text: true, warn, warned: route.warned });
        if (!route.schemas.body) {
          const text = Boolean(route.upload) || !/json/i.test(String(req.headers['content-type'] ?? ''));
          ctx.body = unvalidated({ kind: 'body', route, raw: rawBody, text, warn, warned: route.warned });
        }
      }

      // 5. Handler
      if (this._leaks && !STATIC_HANDLERS.has(route.handler)) this.#guardStream(req, res);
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
      try {
        this.#handleError(err, req, res, requestId);
      } catch {
        res.destroy(); // error handling must never throw: an unhandled rejection here would exit the process
      }
    }
  }

  // a limiter with a shared store may answer with a promise; with the default store it answers at once, and the
  // request does not wait for a turn of the event loop
  #limit(limiter, ip, req, res) {
    const r = limiter.hit(ip);
    if (typeof r.then === 'function') return r.then((v) => this.#limited(v, ip, req, res));
    this.#limited(r, ip, req, res);
  }

  #limited(r, ip, req, res) {
    if (r.storeError) this._event('rate_limit_store_error', { req, ip }, { error: r.storeError });
    if (!r.ok) {
      res.setHeader('Retry-After', String(r.retryAfter));
      if (!r.repeat) this._event('rate_limited', { req, ip }, {}); // once per client and window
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
      status = Number.isInteger(err.status) && err.status >= 400 && err.status <= 599 ? err.status : 500;
      body = { error: err.expose ? err.message : http.STATUS_CODES[status] };
    } else if (req.socket?.destroyed || err?.code === 'ECONNRESET' || err?.message === 'aborted') {
      // (req.destroyed is true after any fully read body; the socket says whether the client is still there)
      // the client went away (mid-body, mid-response): nothing to answer and nothing wrong with the app
      res.destroy();
      return;
    } else {
      this.logger.error?.(`[lootless] unhandled error (request ${requestId})`, err);
      // Never expose internal details (message/stack) in production
      body = { error: 'Internal Server Error', ...(this.dev ? { detail: String(err?.message ?? err) } : {}) };
    }
    if (res.headersSent) {
      res.destroy();
      return;
    }
    body.requestId = requestId;
    if (status >= 500) res.removeHeader('Set-Cookie');
    if (status === 413) res.setHeader('Connection', 'close');
    let payload = safeJsonStringify(body);
    if (this._leaked(payload, req, res)) {
      payload = safeJsonStringify({ error: 'Internal Server Error', requestId });
      status = 500;
    }
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Length', Buffer.byteLength(payload));
    res[CHECKED] = true;
    res.end(payload);
  }

  // ── Permission report ──

  /**
   * What every isolated route may do, and what looks risky. Printed in development when the server starts.
   *   { routes: [{ method, path, tier, handler, fresh, ops: [{ op, access, scope, resource? }], warnings: [] }],
   *     unused: [ops defined on a broker but granted to no route] }
   */
  permissions() {
    const routes = [];
    const granted = new Set();
    const known = new Set();
    for (const r of this.#routes) {
      const iso = r.options.isolate;
      if (!iso) continue;
      const pool = iso.pool;
      for (const op of pool.opNames?.() ?? []) known.add(op);
      const ops = iso.ops.map((op) => ({ op, ...(pool.describeOp?.(op) ?? { access: pool.accessOf(op) }) }));
      for (const o of ops) granted.add(o.op);
      const warnings = [];
      const writes = ops.filter((o) => o.access === 'write');
      if (!iso.fresh && writes.length > 0 && ops.some((o) => o.access === 'read' && o.scope === 'shared')) {
        warnings.push('reads data other users wrote and holds write ops in a reused sandbox: a stored payload could act with this user\'s write access. Use fresh: true, or a transformer for the shared data');
      }
      for (const o of writes) if (o.scope === 'shared') warnings.push(`${o.op} writes shared data: make sure it cannot change what other users wrote`);
      if (iso.session) warnings.push('custom session function: make sure it never gives two users the same session, or they share a sandbox');
      if (ops.length > 5) warnings.push(`grants ${ops.length} ops: a route should hold only the ops its handler uses`);
      routes.push({ method: r.method, path: r.pattern, tier: pool.tier ?? 'unknown', handler: iso.handler, fresh: iso.fresh === true, ops, warnings });
    }
    return { routes, unused: [...known].filter((op) => !granted.has(op)).sort() };
  }

  /** The permission report as text (one block per route). */
  formatPermissions() {
    const report = this.permissions();
    const lines = [];
    for (const r of report.routes) {
      lines.push(`${r.method} ${r.path}  [${r.tier}${r.fresh ? ', fresh' : ''}] handler ${r.handler}`);
      for (const o of r.ops) lines.push(`    ${o.op.padEnd(28)} ${(o.access ?? '?').padEnd(5)} ${o.scope ?? ''}${o.resource ? ` (resource ${o.resource})` : ''}`);
      for (const w of r.warnings) lines.push(`    ! ${w}`);
    }
    if (report.unused.length) lines.push(`unused ops (granted to no route): ${report.unused.join(', ')}`);
    return lines.join('\n');
  }

  // ── Server ──

  /** Binds to 127.0.0.1 by default. Exposing externally requires an explicit host. */
  listen(port = 3000, host = '127.0.0.1') {
    if (this._egress) {
      guardEgress({
        ...this._egress,
        log: (line) => this.logger.warn?.(line),
        // the guard is process-wide: a refusal goes to the app whose request made the connection (this one otherwise)
        onRefused: (info) => {
          const scope = requestScope.getStore();
          (scope?.app ?? this)._egressRefused(info, scope?.req);
        },
      });
    }
    // Lock the process down now that the app has loaded (src/lockdown.js)
    this._activate();
    if (this._lockdown) lockdown({ ...this._lockdown, log: (line) => this.logger.warn?.(line) });
    else if (!LOCAL_ENVS.has(this.env)) this.logger.warn?.('[lootless] lockdown is off in production (lockdown: false): prototype pollution is not refused');
    if (this.dev) {
      const text = this.formatPermissions();
      if (text) this.logger.info?.(`[lootless] isolated routes and their permissions:\n${text}`);
    }
    const server = http.createServer(
      { requestTimeout: 30_000, headersTimeout: 10_000, maxHeaderSize: 16 * 1024, keepAliveTimeout: 5_000 },
      this.handle,
    );
    server.maxRequestsPerSocket = 1000;
    endStalled(server);
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => resolve(server));
    });
  }
}

export const createApp = (options) => new App(options);

const LOCAL_ENVS = new Set(['development', 'test']);
const requestScope = new AsyncLocalStorage();
let hostChecksReported = false;

/**
 * What the app checks responses and logs for (src/secrets.js). Default: reported (secret_leak) and redacted from logs,
 * outside test. block: true also replaces responses that carry an unguessable secret (the app's key, values) with a
 * 500. values: more secrets (strings or Buffers); env: false to skip environment variables.
 */
function secretsPlan(option, env) {
  if (option === false) return null;
  if (option !== undefined && option !== true && (option === null || typeof option !== 'object' || Array.isArray(option))) throw new TypeError('[lootless] secrets must be true, false, or { values, env }');
  const extra = typeof option === 'object' ? option : {};
  checkKeys('secrets', extra, SECRETS_KEYS);
  if (extra.values !== undefined && (!Array.isArray(extra.values) || extra.values.some((v) => typeof v !== 'string' && !Buffer.isBuffer(v)))) throw new TypeError('[lootless] secrets.values must be an array of strings or Buffers');
  // shorter ones are not looked for (they turn up in ordinary output): said here, not ignored
  for (const [i, v] of (extra.values ?? []).entries()) if (Buffer.byteLength(v) < 8) throw new TypeError(`[lootless] secrets.values[${i}] is shorter than 8 bytes: too short to look for in responses`);
  if (extra.env !== undefined && typeof extra.env !== 'boolean') throw new TypeError('[lootless] secrets.env must be a boolean');
  if (extra.block !== undefined && typeof extra.block !== 'boolean') throw new TypeError('[lootless] secrets.block must be a boolean');
  if (env === 'test' && option !== true) return null;
  return { block: extra.block === true, values: extra.values ?? [], env: extra.env !== false };
}

/**
 * Where listen() lets this process connect (src/egress.js). Default: metadata and link-local addresses refused in
 * production, reported in development, nothing in test. { allow } refuses everything else too. false turns it off.
 * With a lootless.policy.json, the destinations come from its allow.egress, and allow / allowMetadata here are refused.
 */
function egressPlan(option, env) {
  if (option === false) {
    // with a policy, turning egress off is an exception like any other: it belongs in the reviewed file
    const policy = appPolicy();
    if (policy) throw new ConfigError('createApp', [{ message: `egress: false turns off the egress checks, but this app has ${policy.file}`, fix: 'leave egress on and list destinations in allow.egress of lootless.policy.json; to allow cloud metadata, "egressMetadata": { "reason": "..." }' }]);
    return null;
  }
  if (option !== undefined && option !== true && (option === null || typeof option !== 'object' || Array.isArray(option))) throw new TypeError('[lootless] egress must be true, false, or { allow }');
  const extra = typeof option === 'object' ? option : {};
  checkKeys('egress', extra, EGRESS_KEYS);
  try {
    egressInCode(extra);
  } catch (e) {
    if (!e.policyFix) throw e;
    throw new ConfigError('createApp', [{ message: `egress: this app has ${e.policyFile}, so its egress destinations go there, each with a reason`, fix: `in "allow" of lootless.policy.json: ${e.policyFix.join(', ')}; and remove egress.allow / allowMetadata here` }]);
  }
  if (env === 'test' && option !== true) return null;
  if (extra.allowMetadata !== undefined && typeof extra.allowMetadata !== 'boolean') throw new TypeError('[lootless] egress.allowMetadata must be a boolean');
  return { mode: env === 'development' && option !== true ? 'report' : 'enforce', allow: extra.allow, allowMetadata: extra.allowMetadata === true };
}

/**
 * What listen() locks down. Default: enforce in production, report in development (what production would refuse is
 * logged), nothing in test. lockdown: false turns it off; an object keeps it on with exceptions.
 */
function lockdownPlan(option, env) {
  if (option === false) return null;
  if (option !== undefined && option !== true && (option === null || typeof option !== 'object' || Array.isArray(option))) throw new TypeError('[lootless] lockdown must be true, false, or { strict, allowCodeGeneration, allowModules }');
  const extra = typeof option === 'object' ? option : {};
  checkKeys('lockdown', extra, LOCKDOWN_KEYS);
  if (extra.strict !== undefined && typeof extra.strict !== 'boolean') throw new TypeError('[lootless] lockdown.strict must be a boolean');
  if (extra.strict !== true && (extra.allowCodeGeneration !== undefined || extra.allowModules !== undefined)) throw new TypeError('[lootless] lockdown.allowCodeGeneration and allowModules are exceptions to strict: true');
  if (extra.allowCodeGeneration !== undefined && typeof extra.allowCodeGeneration !== 'boolean') throw new TypeError('[lootless] lockdown.allowCodeGeneration must be a boolean');
  if (extra.allowModules !== undefined && (!Array.isArray(extra.allowModules) || extra.allowModules.some((m) => typeof m !== 'string'))) throw new TypeError('[lootless] lockdown.allowModules must be an array of module names');
  // An exceptions object keeps the environment's mode; only true forces enforcement everywhere
  if (env === 'test' && option !== true) return null;
  // prototypes are refused in every mode; report mode applies to the strict refusals
  return { mode: env === 'development' && option !== true ? 'report' : 'enforce', strict: extra.strict === true, allowCodeGeneration: extra.allowCodeGeneration === true, allowModules: extra.allowModules ?? [] };
}

