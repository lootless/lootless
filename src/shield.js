// Shield: a hardening reverse proxy for apps you cannot rewrite (Express, Next.js, Django, Rails, ...).
//
//   client ──> Shield ──> your app (on localhost or a Unix socket)
//
// Shield blocks request shapes behind recent framework breaches before they reach the app, and hardens responses:
// - headers only proxies or frameworks should set (x-middleware-subrequest: Next.js CVE-2025-29927; x-original-url,
//   method overrides, spoofed x-forwarded-*) are stripped, and Shield sets the forwarding headers itself
// - path manipulation (..%2f, %2e%2e, ..;/, //, backslash, NUL) is rejected instead of normalized
// - prototype-pollution keys (__proto__, constructor, prototype) in JSON bodies, form bodies, and query strings
// - request smuggling signals (Content-Length together with Transfer-Encoding), unknown methods, upgrades
// - cross-site state-changing requests (Fetch Metadata and Origin), unknown Host headers (DNS rebinding)
// - oversized bodies, slow clients, request floods
// - what a declared route does not take, when `routes` declares some (src/shield-routes.js)
// - upstream 5xx bodies (stack traces, SQL errors) are replaced; Server/X-Powered-By are removed; security headers and
//   cookie attributes are added when the app does not set them
// Shield is a filter in front of the app, not isolation: a bug the filter does not recognize still reaches the app.
// Pair it with the isolation layer for code you control (see docs/ISOLATION.md).
import { pipeline } from 'node:stream';
import { lockdown } from './lockdown.js';
import http from 'node:http';
import { onSocketClose } from './socket-close.js';
import { ShieldRoutes } from './shield-routes.js';
import { ValidationError } from './validate.js';
import { RateLimiter, positiveInt, checkKeys, normalizeIp } from './ratelimit.js';
export { MemoryStore } from './ratelimit.js';
export { s } from './validate.js';

const KEYS = new Set(['upstream', 'allowedHosts', 'env', 'trustProxy', 'rateLimit', 'limits', 'csrf', 'allowedOrigins', 'paths', 'pollutionGuard', 'hideErrors', 'headers', 'cookies', 'timeouts', 'onEvent', 'lockdown', 'routes', 'routesMode', 'onlyDeclared']);
const LIMIT_KEYS = new Set(['body', 'url', 'jsonDepth', 'queryParams']);
const PATH_KEYS = new Set(['allowSemicolon']);
const HEADER_KEYS = new Set(['frameOptions', 'hsts', 'referrerPolicy', 'csp', 'cspReportOnly']);
const COOKIE_KEYS = new Set(['secure', 'sameSite']);
const TIMEOUT_KEYS = new Set(['headers', 'request', 'upstream']);
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const DEV_HOST = /^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/;
const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'te', 'trailer', 'upgrade', 'proxy-authorization', 'proxy-authenticate']);
// Request headers clients must not control. Matching ones are dropped; the first group is also reported as an attack signal.
const SUSPICIOUS_REQUEST = /^(x-middleware-.*|x-nextjs-.*|x-invoke-.*|x-original-url|x-rewrite-url|x-http-method(-override)?|x-method-override)$/;
const SPOOFABLE_REQUEST = new RegExp(`^(${[
  'x-forwarded(-.*)?', 'forwarded(-for(-ip)?)?', 'x-original-forwarded-for', 'x-real-ip', 'x-client-ip', 'client-ip', 'x-client-address',
  'x-remote-(ip|addr|host)', 'x-originating-ip', 'x-original-host', 'x-host', '(x-)?true-client-ip', 'x-cluster-client-ip', '(wl-)?proxy-client-ip',
  // as a CDN or cloud load balancer names it: an app that reads one trusts that only that service sets it
  'cf-connecting-ip(v6)?', 'cf-pseudo-ipv4', 'fastly-client-ip', 'fly-client-ip', 'x-envoy-external-address', 'x-azure-(clientip|socketip)', 'x-appengine-user-ip', 'x-nf-client-connection-ip', 'x-vercel-.*', 'cloudfront-viewer-address',
].join('|')})$`);
/** A cookie name as a browser means it is ASCII. Others can read as another name upstream: U+00A0 "__Host-sid" is trimmed to __Host-sid. */
const plainCookies = (header) => header.split(';').filter((c) => !/[^\x20-\x7e\t]/.test(c.split('=', 1)[0])).join(';').trim();
const LEAKY_RESPONSE = /^(server|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-runtime|x-middleware-.*)$/;
const POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
// Broad on purpose: apps often configure their parsers for extra types (text/json, application/csp-report, ...)
const JSON_TYPE = /json/i;
const FORM_TYPE = /x-www-form-urlencoded/i;
// Connection may name hop-by-hop headers to drop, but never these: dropping them changes what the app sees
const END_TO_END = new Set(['host', 'content-type', 'content-length', 'cookie', 'authorization', 'origin', 'referer', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest', 'user-agent', 'accept']);

class Reject extends Error {
  constructor(status, message, event, detail) {
    super(message);
    this.status = status;
    this.event = event;
    this.detail = detail;
  }
}

function parseUpstream(u) {
  if (u && typeof u === 'object' && typeof u.socketPath === 'string') return { socketPath: u.socketPath };
  let url;
  try {
    url = new URL(String(u));
  } catch {
    throw new TypeError('[lootless] shield.upstream must be an http:// URL or { socketPath }');
  }
  if (url.protocol !== 'http:' || url.pathname !== '/' || url.search || url.username) {
    throw new TypeError('[lootless] shield.upstream must be a plain http://host:port URL (the app should listen on localhost or a private network)');
  }
  return { host: url.hostname.replace(/^\[|\]$/g, ''), port: Number(url.port || 80) };
}

/** Reject path manipulation instead of normalizing it: the app and Shield must never disagree about which path was asked for. */
function checkTarget(rawUrl, { maxUrl, allowSemicolon }) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('/') || rawUrl.length > maxUrl) throw new Reject(400, 'Bad request target', 'bad_path');
  // a request target has no fragment: an app that cuts it off (Express) would route /admin#x to /admin
  if (rawUrl.includes('#')) throw new Reject(400, 'Bad path', 'bad_path', 'fragment');
  const q = rawUrl.indexOf('?');
  const rawPath = q === -1 ? rawUrl : rawUrl.slice(0, q);
  if (/%2f|%5c|%00/i.test(rawPath) || rawPath.includes('\\')) throw new Reject(400, 'Bad path', 'bad_path', 'encoded separator');
  if (!allowSemicolon && rawPath.includes(';')) throw new Reject(400, 'Bad path', 'bad_path', 'semicolon');
  const parts = rawPath === '/' ? [] : rawPath.slice(1).split('/');
  if (parts.length && parts[parts.length - 1] === '') parts.pop();
  for (const p of parts) {
    let seg;
    try {
      seg = decodeURIComponent(p);
    } catch {
      throw new Reject(400, 'Bad path', 'bad_path', 'encoding');
    }
    const bare = seg.split(';')[0];
    if (seg === '' || bare === '.' || bare === '..' || /[\x00-\x1f\x7f]/.test(seg)) throw new Reject(400, 'Bad path', 'bad_path', 'dot or empty segment');
  }
  return q === -1 ? '' : rawUrl.slice(q + 1);
}

// A body is checked as UTF-8 text, so it must be what the app will read: in UTF-7, "+AF8AXw-proto+AF8AXw-" is
// __proto__ to an app that honours the charset. The charsets accepted are those where an ASCII name, quote, or
// backslash is the same bytes as in UTF-8 (so not UTF-7, UTF-16, or Shift_JIS).
const CHARSETS = /^(utf-?8|(us-)?ascii|iso-8859-\d{1,2}|latin1|windows-125\d|euc-kr)$/i;

/** Every charset the Content-Type mentions must be one of these, written plainly. */
function checkCharset(type) {
  const mentioned = type.match(/charset/gi)?.length ?? 0;
  if (mentioned === 0) return;
  let plain = 0;
  for (const part of type.split(';').slice(1)) {
    const m = /^[ \t]*charset[ \t]*=[ \t]*(?:"([^"\\]*)"|([^\s"]+))[ \t]*$/i.exec(part);
    if (m && CHARSETS.test(m[1] ?? m[2])) plain++;
  }
  if (plain !== mentioned) throw new Reject(415, 'Unsupported charset', 'charset_rejected', type.slice(0, 80));
}

/** qs-style keys: a[__proto__][x], a.constructor.prototype, __proto__ */
function checkParams(search, maxParams, where) {
  let n = 0;
  for (const key of new URLSearchParams(search).keys()) {
    if (++n > maxParams) throw new Reject(400, 'Too many parameters', 'too_many_params', where);
    for (const token of key.split(/[[\].]+/)) {
      if (POLLUTION_KEYS.has(token)) throw new Reject(400, 'Bad request', 'pollution_rejected', `${where} key`);
    }
  }
}

function checkJson(buf, maxDepth) {
  let value;
  try {
    value = JSON.parse(buf.toString('utf8').replace(/^\uFEFF/, '')); // a BOM is accepted, as by the app and body-parser
  } catch {
    throw new Reject(400, 'Malformed JSON', 'bad_json');
  }
  const stack = [[value, 0]];
  while (stack.length) {
    const [v, depth] = stack.pop();
    if (v === null || typeof v !== 'object') continue;
    if (depth >= maxDepth) throw new Reject(400, 'JSON too deep', 'bad_json', 'depth');
    for (const k of Object.keys(v)) {
      if (POLLUTION_KEYS.has(k)) throw new Reject(400, 'Bad request', 'pollution_rejected', 'json key');
      stack.push([v[k], depth + 1]);
    }
  }
}

export class Shield {
  #lockdown;
  #o;
  #upstream;
  #agent;
  #limiter;
  #routes = null;
  #hosts;
  #origins;
  #onEvent;

  constructor(options = {}) {
    if (options.csp !== undefined) throw new Error('[lootless] use shield.headers.csp');
    checkKeys('shield', options, KEYS);
    const env = options.env ?? process.env.NODE_ENV ?? 'production'; // fail closed when nothing says otherwise
    const dev = env === 'development' || env === 'test';
    if (options.lockdown !== undefined && typeof options.lockdown !== 'boolean') throw new TypeError('[lootless] shield.lockdown must be a boolean');
    // Shield runs only its own code: outside development its process is locked down when it listens (src/lockdown.js).
    // lockdown: false is for embedding Shield in a process that runs other code.
    this.#lockdown = !dev && options.lockdown !== false;
    if (options.upstream === undefined) throw new Error('[lootless] shield.upstream is required');
    this.#upstream = parseUpstream(options.upstream);
    if (!dev && !options.allowedHosts?.length) throw new Error('[lootless] shield.allowedHosts is required outside development (Host header / DNS rebinding protection)');
    this.#hosts = options.allowedHosts ? new Set(options.allowedHosts.map((h) => String(h).toLowerCase())) : null;
    for (const o of options.allowedOrigins ?? []) {
      if (!/^https:\/\/[a-z0-9.-]+(:\d{1,5})?$/i.test(o) && !(dev && /^http:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?$/.test(o))) {
        throw new Error(`[lootless] shield.allowedOrigins entries must be exact https origins (got ${JSON.stringify(o)})`);
      }
    }
    this.#origins = new Set((options.allowedOrigins ?? []).map((o) => o.toLowerCase()));
    const limits = options.limits ?? {};
    checkKeys('shield.limits', limits, LIMIT_KEYS);
    const paths = options.paths ?? {};
    checkKeys('shield.paths', paths, PATH_KEYS);
    const headers = options.headers ?? {};
    checkKeys('shield.headers', headers, HEADER_KEYS);
    const cookies = options.cookies ?? {};
    checkKeys('shield.cookies', cookies, COOKIE_KEYS);
    const timeouts = options.timeouts ?? {};
    checkKeys('shield.timeouts', timeouts, TIMEOUT_KEYS);
    for (const k of ['csrf', 'pollutionGuard', 'hideErrors', 'trustProxy']) {
      if (options[k] !== undefined && typeof options[k] !== 'boolean') throw new TypeError(`[lootless] shield.${k} must be a boolean`);
    }
    if (headers.frameOptions !== undefined && !['DENY', 'SAMEORIGIN', false].includes(headers.frameOptions)) throw new TypeError("[lootless] shield.headers.frameOptions must be 'DENY', 'SAMEORIGIN', or false");
    if (cookies.sameSite !== undefined && !['Lax', 'Strict', false].includes(cookies.sameSite)) throw new TypeError("[lootless] shield.cookies.sameSite must be 'Lax', 'Strict', or false");
    this.#o = {
      dev,
      trustProxy: options.trustProxy === true,
      csrf: options.csrf !== false,
      pollutionGuard: options.pollutionGuard !== false,
      hideErrors: options.hideErrors ?? !dev,
      maxBody: positiveInt('shield.limits.body', limits.body ?? 1024 * 1024),
      maxUrl: positiveInt('shield.limits.url', limits.url ?? 8192),
      maxDepth: positiveInt('shield.limits.jsonDepth', limits.jsonDepth ?? 64),
      maxParams: positiveInt('shield.limits.queryParams', limits.queryParams ?? 256),
      allowSemicolon: paths.allowSemicolon === true,
      frameOptions: headers.frameOptions ?? 'DENY',
      hsts: headers.hsts !== false,
      referrerPolicy: headers.referrerPolicy ?? 'strict-origin-when-cross-origin',
      csp: headers.csp,
      cspReportOnly: headers.cspReportOnly === true,
      cookieSecure: cookies.secure !== false,
      sameSite: cookies.sameSite ?? 'Lax',
      headersTimeout: positiveInt('shield.timeouts.headers', timeouts.headers ?? 10_000),
      requestTimeout: positiveInt('shield.timeouts.request', timeouts.request ?? 30_000),
      upstreamTimeout: positiveInt('shield.timeouts.upstream', timeouts.upstream ?? 30_000),
    };
    if (this.#o.csp !== undefined && (typeof this.#o.csp !== 'string' || /[\r\n]/.test(this.#o.csp))) throw new TypeError('[lootless] shield.headers.csp must be a single-line string');
    this.#limiter = options.rateLimit === false ? null : new RateLimiter(options.rateLimit ?? { max: 600 }, { scope: 'shield' });
    if (options.routesMode !== undefined && options.routesMode !== 'enforce' && options.routesMode !== 'report') throw new TypeError("[lootless] shield.routesMode must be 'enforce' or 'report'");
    if (options.onlyDeclared !== undefined && typeof options.onlyDeclared !== 'boolean') throw new TypeError('[lootless] shield.onlyDeclared must be a boolean');
    if (options.routes === undefined && (options.routesMode !== undefined || options.onlyDeclared !== undefined)) throw new Error('[lootless] shield.routesMode and shield.onlyDeclared need shield.routes');
    if (options.routes !== undefined) this.#routes = new ShieldRoutes(options.routes, { maxParams: this.#o.maxParams });
    this.#o.routesReport = options.routesMode === 'report';
    this.#o.onlyDeclared = options.onlyDeclared === true;
    if (options.onEvent !== undefined && typeof options.onEvent !== 'function') throw new TypeError('[lootless] shield.onEvent must be a function');
    this.#onEvent = options.onEvent ?? ((e) => process.stderr.write(`[lootless:shield] ${JSON.stringify(e)}\n`));
    this.#agent = new http.Agent({ keepAlive: true, maxSockets: 256 });
  }

  #event(type, req, detail) {
    try {
      this.#onEvent({ type, ip: this.#clientIp(req), method: req.method, path: String(req.url ?? '').slice(0, 200), ...(detail === undefined ? {} : { detail }) });
    } catch {
      /* a failing logger must not break request handling */
    }
  }

  #clientIp(req) {
    if (this.#o.trustProxy) {
      const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
      const ip = xff.length ? normalizeIp(xff[xff.length - 1]) : null; // "1.2.3.4:5678" from IIS/ARR: one key per client
      if (ip) return ip;
    }
    return req.socket.remoteAddress ?? 'unknown';
  }

  #secure(req) {
    if (req.socket.encrypted) return true;
    return this.#o.trustProxy && String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() === 'https';
  }

  #checkRequest(req) {
    if (!METHODS.has(req.method)) throw new Reject(405, 'Method not allowed', 'bad_method');
    const host = String(req.headers.host ?? '').toLowerCase();
    if (!host || !(this.#hosts ? this.#hosts.has(host) : DEV_HOST.test(host))) throw new Reject(400, 'Invalid Host header', 'invalid_host', host.slice(0, 100));
    if (req.headers.upgrade) throw new Reject(501, 'Upgrades are not supported', 'upgrade_rejected');
    if (req.headers['transfer-encoding'] !== undefined && req.headers['content-length'] !== undefined) throw new Reject(400, 'Bad request', 'smuggling_rejected', 'content-length with transfer-encoding');
    if (req.headers['transfer-encoding'] !== undefined && req.headers['transfer-encoding'].toLowerCase() !== 'chunked') throw new Reject(400, 'Bad request', 'smuggling_rejected', 'transfer-encoding');
    const cl = req.headers['content-length'];
    if (cl !== undefined && (!/^\d{1,15}$/.test(cl))) throw new Reject(400, 'Bad request', 'smuggling_rejected', 'content-length');
    if (cl !== undefined && Number(cl) > this.#o.maxBody) throw new Reject(413, 'Payload too large', 'too_large');
    const search = checkTarget(req.url, this.#o);
    if (this.#o.pollutionGuard && search) checkParams(search, this.#o.maxParams, 'query');
    if (this.#o.csrf && !SAFE_METHODS.has(req.method)) this.#checkCsrf(req, host);
  }

  #checkCsrf(req, host) {
    const origin = req.headers.origin;
    if (origin !== undefined) {
      const o = String(origin).toLowerCase();
      const self = `${this.#secure(req) ? 'https' : 'http'}://${host}`;
      if (o === self || this.#origins.has(o)) return;
      throw new Reject(403, 'Cross-site request rejected', 'csrf_rejected', 'origin');
    }
    if (req.headers['sec-fetch-site'] === 'cross-site') throw new Reject(403, 'Cross-site request rejected', 'csrf_rejected', 'sec-fetch-site');
  }

  #forwardHeaders(req, bodyLength) {
    const out = {};
    const suspicious = [];
    const listed = new Set(String(req.headers.connection ?? '').toLowerCase().split(',').map((s) => s.trim()).filter((h) => h && !END_TO_END.has(h)));
    for (const [k, v] of Object.entries(req.headers)) {
      // Upstreams with CGI-style header names (PHP, WSGI, Rack) read X_Real_IP and X-Real-IP as the same HTTP_X_REAL_IP:
      // underscored names would slip past the checks below. Dropped, as nginx does by default.
      if (k.includes('_')) {
        const dashed = k.replace(/_/g, '-');
        if (SUSPICIOUS_REQUEST.test(dashed) || SPOOFABLE_REQUEST.test(dashed)) suspicious.push(k);
        continue;
      }
      if (HOP_BY_HOP.has(k) || listed.has(k) || SPOOFABLE_REQUEST.test(k)) continue;
      if (SUSPICIOUS_REQUEST.test(k)) {
        suspicious.push(k);
        continue;
      }
      if (k === 'cookie') {
        const kept = plainCookies(v);
        if (kept) out[k] = kept;
        continue;
      }
      out[k] = v;
    }
    if (suspicious.length) this.#event('header_stripped', req, suspicious.join(',').slice(0, 200));
    out.host = req.headers.host; // the validated Host, always
    out['x-forwarded-for'] = this.#clientIp(req);
    out['x-forwarded-proto'] = this.#secure(req) ? 'https' : 'http';
    out['x-forwarded-host'] = req.headers.host;
    if (bodyLength !== undefined) {
      out['content-length'] = String(bodyLength);
    } else if (req.headers['content-length'] !== undefined) {
      out['content-length'] = req.headers['content-length'];
    } else if (req.headers['transfer-encoding'] !== undefined) {
      out['transfer-encoding'] = 'chunked';
    }
    return out;
  }

  #readBody(req) {
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size > this.#o.maxBody) {
          reject(new Reject(413, 'Payload too large', 'too_large'));
          req.destroy();
          return;
        }
        chunks.push(c);
      });
      req.on('end', () => resolve(Buffer.concat(chunks)));
      // a client that left while sending: not an error of Shield's
      req.on('error', () => reject(new Reject(400, 'Bad request', 'client_aborted')));
    });
  }

  #securityHeaders(req, headers) {
    const has = (k) => headers[k] !== undefined;
    if (!has('x-content-type-options')) headers['x-content-type-options'] = 'nosniff';
    if (this.#o.referrerPolicy && !has('referrer-policy')) headers['referrer-policy'] = this.#o.referrerPolicy;
    const csp = String(headers['content-security-policy'] ?? '');
    if (this.#o.frameOptions && !has('x-frame-options') && !/frame-ancestors/i.test(csp)) headers['x-frame-options'] = this.#o.frameOptions;
    if (this.#o.hsts && this.#secure(req) && !has('strict-transport-security')) headers['strict-transport-security'] = 'max-age=63072000; includeSubDomains';
    if (this.#o.csp) {
      const name = this.#o.cspReportOnly ? 'content-security-policy-report-only' : 'content-security-policy';
      if (!has(name)) headers[name] = this.#o.csp;
    }
    const cookies = headers['set-cookie'];
    if (cookies) {
      const secure = this.#o.cookieSecure && this.#secure(req);
      headers['set-cookie'] = [].concat(cookies).map((c) => {
        let v = String(c);
        if (secure && !/;\s*secure\s*(;|$)/i.test(v)) v += '; Secure';
        if (this.#o.sameSite && !/;\s*samesite\s*=/i.test(v)) v += `; SameSite=${this.#o.sameSite}`;
        return v;
      });
    }
    return headers;
  }

  #deny(req, res, err) {
    const status = err instanceof Reject ? err.status : 500;
    if (err instanceof Reject) {
      if (err.event) this.#event(err.event, req, err.detail);
    } else this.#event('shield_error', req, String(err?.message ?? err).slice(0, 200));
    if (res.headersSent) {
      res.destroy();
      return;
    }
    const body = `${err instanceof Reject ? err.message : 'Internal Server Error'}\n`;
    res.writeHead(status, this.#securityHeaders(req, {
      'content-type': 'text/plain; charset=utf-8',
      'content-length': String(Buffer.byteLength(body)),
      'cache-control': 'no-store',
      ...(status === 405 ? { allow: [...METHODS].join(', ') } : {}),
      ...(status === 413 || status === 400 ? { connection: 'close' } : {}),
    }));
    res.end(req.method === 'HEAD' ? undefined : body);
  }

  /** The declared route of this request, its path parameters and query checked; null when there is none to check. */
  #declared(req, hasBody) {
    const found = this.#routes.match(req.method, req.url);
    if (found?.preflight) {
      this.#schema(req, found.preflight[0], () => this.#routes.checkPreflight(found.preflight, req.url, hasBody));
      return null;
    }
    if (found?.route) {
      this.#schema(req, found, () => this.#routes.checkTarget(found, req.url));
      return found;
    }
    if (found?.spelling) this.#undeclared(req, 400, 'Bad path', `another spelling of ${found.spelling.name}`);
    else if (found) this.#undeclared(req, 405, 'Method not allowed', `${found.methods.join(', ')} declared`);
    else if (this.#o.onlyDeclared) this.#undeclared(req, 404, 'Not found', 'no such route');
    return null;
  }

  #undeclared(req, status, message, detail) {
    if (!this.#o.routesReport) throw new Reject(status, message, 'undeclared_route', detail);
    this.#event('undeclared_route', req, `${detail} (report)`);
  }

  /** Run one check of a declared route: a refusal, or an event when only reporting. Issues name fields, never values. */
  #schema(req, { route }, check) {
    try {
      return check();
    } catch (e) {
      if (!(e instanceof ValidationError)) throw e;
      const detail = `${route.name}: ${e.issues.slice(0, 5).map((i) => `${i.path}: ${i.message}`).join('; ')}`.slice(0, 500);
      if (!this.#o.routesReport) throw new Reject(400, 'Invalid request', 'schema_rejected', detail);
      this.#event('schema_rejected', req, `${detail} (report)`);
      return undefined;
    }
  }

  /** Request handler: usable with http.createServer, or mounted in an existing server. */
  handle = async (req, res) => {
    try {
      // first, so that requests refused by the checks count too (each is an event)
      if (this.#limiter) {
        let r = this.#limiter.hit(this.#clientIp(req));
        if (typeof r.then === 'function') {
          r = await r;
          if (req.socket.destroyed) return; // the client left meanwhile
        }
        if (r.storeError) this.#event('rate_limit_store_error', req, r.storeError);
        if (!r.ok) {
          res.setHeader('retry-after', String(r.retryAfter));
          throw new Reject(429, 'Too many requests', r.repeat ? null : 'rate_limited'); // an event once per client and window
        }
      }
      this.#checkRequest(req);
      const type = String(req.headers['content-type'] ?? '');
      const hasBody = req.headers['content-length'] !== undefined ? req.headers['content-length'] !== '0' : req.headers['transfer-encoding'] !== undefined;
      const media = String(type ?? '').split(';')[0].trim();
      const inspect = this.#o.pollutionGuard && hasBody && (JSON_TYPE.test(media) || FORM_TYPE.test(media));
      // A compressed body cannot be inspected, and apps that inflate request bodies would parse what Shield never saw
      const encoding = String(req.headers['content-encoding'] ?? 'identity').trim().toLowerCase();
      if (this.#o.pollutionGuard && hasBody && encoding !== 'identity') throw new Reject(415, 'Encoded request bodies are not accepted', 'encoded_body_rejected', encoding.slice(0, 40));
      const declared = this.#routes ? this.#declared(req, hasBody) : null;
      const wanted = declared !== null && this.#schema(req, declared, () => this.#routes.needsBody(declared, { hasBody, type, encoding })) === true;
      let body;
      if (inspect) checkCharset(type);
      if (inspect || (wanted && hasBody)) body = await this.#readBody(req);
      if (inspect) {
        if (body.length) {
          if (JSON_TYPE.test(media)) checkJson(body, this.#o.maxDepth);
          else checkParams(body.toString('utf8'), this.#o.maxParams, 'form');
        }
      }
      if (wanted) this.#schema(req, declared, () => this.#routes.checkBody(declared, body ?? null, type));
      await this.#proxy(req, res, body);
    } catch (err) {
      this.#deny(req, res, err);
    }
  };

  #proxy(req, res, body) {
    return new Promise((resolve, reject) => {
      if (res.destroyed) return resolve(); // the client left while its body was read: no events would come any more
      const up = http.request({
        ...this.#upstream,
        agent: this.#agent,
        method: req.method,
        path: req.url,
        headers: this.#forwardHeaders(req, body?.length),
        timeout: this.#o.upstreamTimeout,
      });
      let failed = false;
      const fail = (err) => {
        if (failed) return;
        failed = true;
        up.destroy();
        reject(err);
      };
      up.on('timeout', () => fail(new Reject(504, 'Upstream timeout', 'upstream_timeout')));
      up.on('error', () => fail(new Reject(502, 'Bad gateway', 'upstream_unavailable')));
      // The client left before the upstream answered: give the upstream connection back now. Answering a closed response
      // threw from the event handler (pipeline on a destroyed stream), which ended the process.
      let answered = false;
      const left = () => {
        if (!answered) fail(new Reject(400, 'Bad request', 'client_aborted'));
        else if (!res.writableFinished) {
          // answered, and queued behind another response: without a socket yet, it emits nothing when destroyed
          res.destroy();
          up.destroy();
          resolve();
        }
      };
      const unwatch = onSocketClose(req.socket, left);
      res.once('close', () => {
        unwatch();
        left();
        // An upstream may answer before it has read the body (a 401 to an upload), and stop reading. Left there, the
        // connection to it stayed taken, and the client's paused: its next request was not seen, nor that it had left.
        // The rest is read, up to the size limit, and dropped.
        if (body === undefined && !req.readableEnded) {
          req.unpipe(up);
          up.destroy();
          req.resume();
        }
      });
      // an upstream that ends without a response Shield can pass on (a 101 nobody asked for): not a request that waits
      up.on('upgrade', (ur, socket) => {
        socket.destroy();
        fail(new Reject(502, 'Bad gateway', 'upstream_invalid'));
      });
      up.on('close', () => {
        if (!answered) fail(new Reject(502, 'Bad gateway', 'upstream_unavailable'));
      });
      const respond = (ur) => {
        if (failed || res.destroyed) {
          ur.destroy();
          if (!failed) fail(new Reject(400, 'Bad request', 'client_aborted'));
          return;
        }
        answered = true;
        const status = ur.statusCode ?? 502;
        if (this.#o.hideErrors && status >= 500) {
          ur.resume();
          this.#event('upstream_error', req, status);
          const text = `${http.STATUS_CODES[status] ?? 'Error'}\n`;
          res.writeHead(status, this.#securityHeaders(req, { 'content-type': 'text/plain; charset=utf-8', 'content-length': String(Buffer.byteLength(text)), 'cache-control': 'no-store' }));
          res.end(req.method === 'HEAD' ? undefined : text);
          resolve();
          return;
        }
        const headers = {};
        const listed = new Set(String(ur.headers.connection ?? '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean));
        for (const [k, v] of Object.entries(ur.headers)) {
          if (HOP_BY_HOP.has(k) || listed.has(k) || LEAKY_RESPONSE.test(k)) continue;
          headers[k] = v;
        }
        res.writeHead(status, this.#securityHeaders(req, headers));
        // pipeline, not pipe: when the client goes away it destroys the upstream response too, so the socket goes back
        // (pipe left it paused forever; 256 aborted downloads exhausted the agent and stalled Shield)
        pipeline(ur, res, () => resolve());
      };
      up.on('response', (ur) => {
        try {
          respond(ur);
        } catch {
          // a status or header Node refuses to send (status 099): thrown from this handler, it ended the process
          ur.destroy();
          fail(new Reject(502, 'Bad gateway', 'upstream_invalid'));
        }
      });
      if (body !== undefined) {
        up.end(body);
        return;
      }
      // Stream other bodies (uploads) with a running size check
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size > this.#o.maxBody) {
          req.unpipe(up);
          fail(new Reject(413, 'Payload too large', 'too_large'));
          req.destroy();
        }
      });
      req.on('error', () => fail(new Reject(400, 'Bad request', 'client_aborted')));
      req.pipe(up);
    });
  }

  /** Create an http.Server running this shield, with slow-client timeouts set. */
  createServer() {
    const server = http.createServer({ requestTimeout: this.#o.requestTimeout, headersTimeout: this.#o.headersTimeout }, this.handle);
    server.on('upgrade', (req, socket) => {
      this.#event('upgrade_rejected', req);
      socket.end('HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    });
    server.on('close', () => this.#agent.destroy());
    return server;
  }

  /** Binds to 127.0.0.1 unless a host is given, like the app: exposing Shield is an explicit choice. */
  listen(port, host = '127.0.0.1') {
    if (this.#lockdown) lockdown({ strict: true }); // Shield runs only its own code: nothing to conflict with
    const server = this.createServer();
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => resolve(server));
    });
  }
}

export const createShield = (options) => new Shield(options);
