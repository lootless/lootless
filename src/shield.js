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
import { onSocketClose, endStalled } from './socket-close.js';
import { eventSink } from './events.js';
import { Refusal, checkFraming, parseTarget, headerKind, isPlainName } from './request-gate.js';
import { markGated } from './start-gate.js';
import { ShieldRoutes } from './shield-routes.js';
import { ValidationError } from './validate.js';
import { RateLimiter, positiveInt, checkKeys, normalizeIp, rateKey } from './ratelimit.js';
export { MemoryStore } from './ratelimit.js';
export { s } from './validate.js';

const KEYS = new Set(['upstream', 'allowedHosts', 'env', 'trustProxy', 'rateLimit', 'limits', 'csrf', 'allowedOrigins', 'paths', 'pollutionGuard', 'hideErrors', 'headers', 'cookies', 'timeouts', 'onEvent', 'lockdown', 'routes', 'routesMode', 'onlyDeclared']);
const LIMIT_KEYS = new Set(['body', 'url', 'jsonDepth', 'queryParams', 'concurrent']);
const MAX_UPSTREAM = 256; // connections to the upstream
const QUEUE_MS = 10_000; // how long a request waits for one of them
/** Bodies up to this size are read before a connection to the upstream is taken, so a slow client holds none. */
const READ_FIRST = 64 * 1024;
const MAX_STREAMS = MAX_UPSTREAM / 2; // connections that bodies sent on as they arrive may hold: a slow upload holds one for as long as it takes
const MAX_WAITING = 64 * 1024 * 1024; // bytes of bodies being read, or read and waiting for their turn
const MAX_CLIENT_WAITING = MAX_WAITING / 4; // of them, one client's
const MAX_LOOKED_AT = 32; // clients that wait, looked at when a place is free
const PATH_KEYS = new Set(['allowSemicolon']);
const HEADER_KEYS = new Set(['frameOptions', 'hsts', 'referrerPolicy', 'csp', 'cspReportOnly']);
const COOKIE_KEYS = new Set(['secure', 'sameSite']);
const TIMEOUT_KEYS = new Set(['headers', 'request', 'upstream']);
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const DEV_HOST = /^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/;
const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'te', 'trailer', 'upgrade', 'proxy-authorization', 'proxy-authenticate']);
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

/** What src/request-gate.js answered, thrown when it is a refusal. */
function passed(answer) {
  if (answer instanceof Refusal) throw new Reject(answer.status, answer.message, answer.event, answer.detail);
  return answer;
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

// A body is checked as UTF-8 text, so it must be what the app will read: in UTF-7, "+AF8AXw-proto+AF8AXw-" is
// __proto__ to an app that honours the charset. The charsets accepted are those where an ASCII name, quote, or
// backslash is the same bytes as in UTF-8 (so not UTF-7, UTF-16, or Shift_JIS).
const CHARSETS = /^(utf-?8|(us-)?ascii|iso-8859-\d{1,2}|latin1|windows-125\d|koi8-[ru]|euc-(kr|jp)|binary)$/i;

/** Every charset the Content-Type mentions must be one of these, written plainly. */
function checkCharset(type) {
  // (a longer word is not one: boundary=charset1)
  const mentioned = type.match(/charset(?![\w-])/gi)?.length ?? 0;
  if (mentioned === 0) return;
  let plain = 0;
  for (const part of type.split(';').slice(1)) {
    const m = /^[ \t]*charset[ \t]*=[ \t]*(?:"([^"\\]*)"|([^\s"]+))[ \t]*$/i.exec(part);
    if (m && CHARSETS.test(m[1] ?? m[2])) plain++;
  }
  if (plain !== mentioned) throw new Reject(415, 'Unsupported charset', 'charset_rejected', type.slice(0, 80));
}

const hasBody = (req) => (req.headers['content-length'] !== undefined ? req.headers['content-length'] !== '0' : req.headers['transfer-encoding'] !== undefined);

/** qs-style keys: a[__proto__][x], a.constructor.prototype, __proto__; after ";" too, which some read as "&" */
function checkParams(search, maxParams, where) {
  let n = 0;
  const checkKey = (key) => {
    for (const token of key.split(/[[\].;]+/)) {
      if (POLLUTION_KEYS.has(token)) throw new Reject(400, 'Bad request', 'pollution_rejected', `${where} key`);
    }
  };
  for (const key of new URLSearchParams(search).keys()) {
    if (++n > maxParams) throw new Reject(400, 'Too many parameters', 'too_many_params', where);
    checkKey(key);
  }
  // qs (Express) ends the name at "]=" when there is one, after it reads %5B and %5D as brackets: a[x=1][b]=2 is a, "x=1", b
  if (search.includes('=') && /(\]|%5D)=/i.test(search)) {
    for (const part of search.split('&')) {
      const plain = part.replace(/%5B/gi, '[').replace(/%5D/gi, ']');
      const end = plain.indexOf(']=');
      if (end !== -1 && plain.indexOf('=') < end) checkKey(new URLSearchParams(`x=${plain.slice(0, end + 1)}`).get('x'));
    }
  }
  if (search.includes(';')) checkLoosePairs(search.replaceAll(';', '&'), where);
}

const MANY_PAIRS = 4096;
/**
 * Pairs that may not be meant as parameters (split at ";" too, or text that some app may read as a form): not limited in
 * number, so they are read one by one only when one of the names is somewhere in them.
 */
function checkLoosePairs(pairs, where) {
  const text = new URLSearchParams(`x=${pairs.replaceAll('&', '%0A')}`).get('x');
  for (const name of POLLUTION_KEYS) if (text.includes(name)) return checkParams(pairs.replaceAll(';', '&'), MANY_PAIRS, where);
}

/**
 * A body whose type does not say JSON, but which starts as JSON does: apps that parse without looking at the type
 * (await req.json(), a parser set to every type) read it. What does not parse as JSON is not JSON to them either:
 * false then.
 */
function checkUntypedJson(buf, maxDepth) {
  try {
    checkJson(buf, maxDepth);
    return true;
  } catch (e) {
    if (e.message !== MALFORMED) throw e;
    return false;
  }
}
const MALFORMED = 'Malformed JSON';

function checkJson(buf, maxDepth) {
  let value;
  try {
    value = JSON.parse(buf.toString('utf8').replace(/^\uFEFF/, '')); // a BOM is accepted, as by the app and body-parser
  } catch {
    throw new Reject(400, MALFORMED, 'bad_json');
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
  #concurrent;
  #waitingBytes = 0;
  // rate key → { active: its requests at the upstream, streams: those of them whose body is sent on as it arrives,
  // waiting: what starts each that waits, bytes: of its bodies in memory }
  #clients = new Map();
  #active = 0;
  #streams = 0;
  #queue = new Set(); // the clients that wait
  #fair;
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
    this.#onEvent = eventSink(options.onEvent ?? ((e) => process.stderr.write(`[lootless:shield] ${JSON.stringify(e)}\n`)));
    // Requests one client may have at the upstream at once: without it, one client held every connection to it. Without
    // a rate limit there is no per-client accounting (all clients may share an address), so this is off too unless set.
    this.#concurrent = limits.concurrent === undefined ? (this.#limiter ? MAX_UPSTREAM / 4 : Infinity) : positiveInt('shield.limits.concurrent', limits.concurrent);
    this.#fair = limits.concurrent === undefined && this.#limiter !== null;
    this.#agent = new http.Agent({ keepAlive: true, maxSockets: MAX_UPSTREAM });
  }

  #event(type, req, detail) {
    // the path only: queries carry tokens, and events go to logs
    this.#onEvent({ type, ip: this.#clientIp(req), method: req.method, path: String(req.url ?? '').split(/[?#]/, 1)[0].slice(0, 200), ...(detail === undefined ? {} : { detail }) });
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
    passed(checkFraming(req.headers, req.rawHeaders));
    const cl = req.headers['content-length'];
    if (cl !== undefined && Number(cl) > this.#o.maxBody) throw new Reject(413, 'Payload too large', 'too_large');
    const { search } = passed(parseTarget(req.url, this.#o));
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
      const kind = headerKind(k);
      // Upstreams with CGI-style header names (PHP, WSGI, Rack) read X_Real_IP and X-Real-IP as the same HTTP_X_REAL_IP:
      // names with other characters than letters, digits, and dashes are dropped, as nginx does by default.
      if (!isPlainName(k)) {
        if (kind !== null) suspicious.push(k);
        continue;
      }
      if (HOP_BY_HOP.has(k) || listed.has(k) || kind === 'forwarding') continue;
      if (kind === 'internal' || kind === 'steering' || (kind === 'user' && !this.#o.trustProxy)) {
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

  #client(req) {
    const key = rateKey(this.#clientIp(req));
    let client = this.#clients.get(key);
    if (!client) this.#clients.set(key, (client = { key, active: 0, streams: 0, waiting: new Set(), bytes: 0, reading: 0 }));
    return client;
  }

  /** Forget a client that has nothing here any more. */
  #forget(client) {
    // reading: a body of its may be on its way with no byte here yet. A record removed while in use would be counted beside a new one
    if (client.active === 0 && client.bytes === 0 && client.reading === 0 && client.waiting.size === 0 && this.#clients.get(client.key) === client) this.#clients.delete(client.key);
  }

  /**
   * Counts bytes of a body kept in memory for a client; false when they are more than it, or all together, may have.
   * What one may have shrinks as the memory fills, so that a few clients do not take it all from the others.
   */
  #keep(client, n) {
    const most = Math.max(MAX_WAITING, 4 * this.#o.maxBody);
    const share = this.#concurrent !== Infinity ? Math.max(READ_FIRST, Math.min(Math.max(MAX_CLIENT_WAITING, this.#o.maxBody), (most - this.#waitingBytes) / 2)) : most;
    if (client.bytes + n > share || this.#waitingBytes + n > most) return false;
    client.bytes += n;
    this.#waitingBytes += n;
    return true;
  }

  #drop(client, n) {
    client.bytes -= n;
    this.#waitingBytes -= n;
    this.#forget(client);
  }

  #readBody(req) {
    const client = this.#client(req);
    client.reading++;
    return new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      let over = false;
      const done = (settle, value) => {
        if (over) return;
        over = true;
        client.reading--;
        this.#drop(client, size);
        settle(value);
      };
      req.on('data', (c) => {
        if (over) return;
        if (size + c.length > this.#o.maxBody) {
          done(reject, new Reject(413, 'Payload too large', 'too_large'));
          req.destroy();
          return;
        }
        if (!this.#keep(client, c.length)) {
          done(reject, new Reject(429, 'Too many requests at once', 'too_many_concurrent', 'bodies'));
          return;
        }
        size += c.length;
        chunks.push(c);
      });
      req.on('end', () => done(resolve, Buffer.concat(chunks)));
      // a client that left while sending: not an error of Shield's
      const left = () => done(reject, new Reject(400, 'Bad request', 'client_aborted'));
      req.on('error', left);
      req.on('close', left);
    });
  }

  /**
   * The first character of a body that is not white space, as { first }, the body left to be read again. When the body
   * ends without one: { body }.
   */
  #firstChar(req) {
    const client = this.#client(req);
    client.reading++;
    return new Promise((resolve, reject) => {
      const read = [];
      let size = 0;
      const done = (settle, value) => {
        for (const [name, fn] of listeners) req.off(name, fn);
        client.reading--;
        this.#drop(client, size);
        settle(value);
      };
      const look = () => {
        for (let chunk; (chunk = req.read()) !== null; ) {
          if (!this.#keep(client, chunk.length)) return done(reject, new Reject(429, 'Too many requests at once', 'too_many_concurrent', 'bodies'));
          read.push(chunk);
          size += chunk.length;
          const at = chunk.findIndex((c) => c !== 32 && c !== 9 && c !== 10 && c !== 13 && c !== 0xef && c !== 0xbb && c !== 0xbf);
          if (at === -1 && size <= this.#o.maxBody) continue;
          req.unshift(Buffer.concat(read));
          return done(resolve, { first: at === -1 ? undefined : String.fromCharCode(chunk[at]) });
        }
      };
      const listeners = [
        ['readable', look],
        ['end', () => done(resolve, { body: Buffer.concat(read) })],
        ['error', () => done(reject, new Reject(400, 'Bad request', 'client_aborted'))],
        ['close', () => done(reject, new Reject(400, 'Bad request', 'client_aborted'))],
      ];
      for (const [name, fn] of listeners) req.on(name, fn);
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
      // a body not read to its end is not read further, and nothing after it on the connection would be
      ...(status === 413 || status === 400 || (hasBody(req) && !req.complete) ? { connection: 'close' } : {}),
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

  /** Whether this client may take one more connection to the upstream, for a body sent on as it arrives (stream) or not. */
  #mayStart(client, stream) {
    if (this.#active >= MAX_UPSTREAM || client.active >= this.#concurrent) return false;
    if (!this.#fair) return true; // a share set by hand, or none: it is what one client may have
    // half of what is free, at most: the more are taken, the less one client may add, and a new one finds a place
    if (client.active > 0 && client.active >= (MAX_UPSTREAM - this.#active) / 2) return false;
    if (!stream) return true;
    return this.#streams < MAX_STREAMS && (client.streams === 0 || client.streams < (MAX_STREAMS - this.#streams) / 2);
  }

  /** A place is free: to the clients that wait, each in its turn. */
  #next() {
    let looked = 0;
    for (const client of this.#queue) {
      if (this.#active >= MAX_UPSTREAM || ++looked > MAX_LOOKED_AT) return;
      // behind the others, for its next
      this.#queue.delete(client);
      for (const go of client.waiting) {
        if (!this.#mayStart(client, go.stream)) continue;
        go();
        break;
      }
      if (client.waiting.size) this.#queue.add(client);
    }
  }

  /**
   * Wait until this client has fewer than its share of requests at the upstream. Its others wait behind each other, not
   * in front of other clients. Returns what gives the place to the next one.
   */
  #turn(req, size, stream) {
    const client = this.#client(req);
    const start = () => {
      client.active++;
      this.#active++;
      if (stream) {
        client.streams++;
        this.#streams++;
      }
      return () => {
        client.active--;
        this.#active--;
        if (stream) {
          client.streams--;
          this.#streams--;
        }
        this.#forget(client);
        this.#next();
      };
    };
    this.#next(); // those that wait come first, where there is a place for them
    if (this.#mayStart(client, stream)) return start();
    // bodies already read wait in memory, within the same limits as while they are read
    if (!this.#keep(client, size)) {
      this.#forget(client);
      return Promise.reject(new Reject(429, 'Too many requests at once', 'too_many_concurrent'));
    }
    return new Promise((resolve, reject) => {
      const stop = () => {
        clearTimeout(timer);
        unwatch();
        if (!client.waiting.delete(go)) return;
        if (!client.waiting.size) this.#queue.delete(client);
        this.#drop(client, size);
      };
      const go = () => {
        const release = start(); // first: a client with nothing here is forgotten
        stop();
        resolve(release);
      };
      go.stream = stream;
      const timer = setTimeout(() => {
        const own = client.active > 0;
        stop();
        // its own requests are in the way, or everybody's
        reject(own ? new Reject(429, 'Too many requests at once', 'too_many_concurrent') : new Reject(503, 'Service unavailable', 'upstream_busy'));
      }, QUEUE_MS);
      let unwatch = () => {};
      client.waiting.add(go);
      this.#queue.add(client);
      unwatch = onSocketClose(req.socket, () => {
        stop();
        reject(new Reject(400, 'Bad request', 'client_aborted'));
      });
    });
  }

  /** Counts a request; the limiter's answer when it is over the limit, else null. */
  async #limited(req) {
    if (!this.#limiter) return null;
    const r = await this.#limiter.hit(this.#clientIp(req));
    if (r.storeError) this.#event('rate_limit_store_error', req, r.storeError);
    return r.ok ? null : r;
  }

  /** Request handler: usable with http.createServer, or mounted in an existing server. */
  handle = async (req, res) => {
    try {
      // first, so that requests refused by the checks count too (each is an event)
      const over = await this.#limited(req);
      if (req.socket.destroyed) return; // the client left meanwhile
      if (over) {
        res.setHeader('retry-after', String(over.retryAfter));
        throw new Reject(429, 'Too many requests', over.repeat ? null : 'rate_limited'); // an event once per client and window
      }
      this.#checkRequest(req);
      const type = String(req.headers['content-type'] ?? '');
      const withBody = hasBody(req);
      const media = String(type ?? '').split(';')[0].trim();
      const inspect = this.#o.pollutionGuard && withBody && (JSON_TYPE.test(media) || FORM_TYPE.test(media));
      // A compressed body cannot be inspected, and apps that inflate request bodies would parse what Shield never saw
      const encoding = String(req.headers['content-encoding'] ?? 'identity').trim().toLowerCase();
      if (this.#o.pollutionGuard && withBody && encoding !== 'identity') throw new Reject(415, 'Encoded request bodies are not accepted', 'encoded_body_rejected', encoding.slice(0, 40));
      const declared = this.#routes ? this.#declared(req, withBody) : null;
      const wanted = declared !== null && this.#schema(req, declared, () => this.#routes.needsBody(declared, { hasBody: withBody, type, encoding })) === true;
      let body;
      // whatever the type says it is: a parser set to every type decodes by the charset too
      if (this.#o.pollutionGuard && withBody) checkCharset(type);
      const small = Number(req.headers['content-length'] ?? Infinity) <= READ_FIRST;
      // nothing says what it is, or only "text": to some apps a form
      const untyped = this.#o.pollutionGuard && withBody && !inspect;
      const formLike = untyped && (media === '' || /^text\/plain$/i.test(media));
      if (inspect || formLike || (withBody && (wanted || small))) body = await this.#readBody(req);
      if (untyped) {
        let first;
        if (body) first = /[^\s\xef\xbb\xbf]/.exec(body.toString('latin1'))?.[0];
        else ({ first, body } = await this.#firstChar(req));
        const json = (first === '{' || first === '[') && checkUntypedJson((body ??= await this.#readBody(req)), this.#o.maxDepth);
        if (!json && formLike) {
          const pairs = body.toString('utf8').split(/[&;]/).filter((p) => p.includes('=')); // text without "=" is text
          checkLoosePairs(pairs.join('&'), 'form');
        }
      }
      if (inspect) {
        if (body.length) {
          if (JSON_TYPE.test(media)) checkJson(body, this.#o.maxDepth);
          else checkParams(body.toString('utf8'), this.#o.maxParams, 'form');
        }
      }
      if (wanted) this.#schema(req, declared, () => this.#routes.checkBody(declared, body ?? null, type));
      const release = await this.#turn(req, body?.length ?? 0, withBody && body === undefined);
      try {
        await this.#proxy(req, res, body);
      } finally {
        release();
      }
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
      // the timeout above starts with a connection: a request that waits for one has its own
      const queued = setTimeout(() => fail(new Reject(503, 'Service unavailable', 'upstream_busy')), QUEUE_MS);
      up.once('socket', () => clearTimeout(queued));
      up.once('close', () => clearTimeout(queued));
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
          // the place at the upstream is given back when the upstream is done, or after a second
          const late = setTimeout(() => ur.destroy(), 1_000);
          ur.on('error', () => {});
          ur.once('close', () => {
            clearTimeout(late);
            resolve();
          });
          ur.resume();
          this.#event('upstream_error', req, status);
          const text = `${http.STATUS_CODES[status] ?? 'Error'}\n`;
          res.writeHead(status, this.#securityHeaders(req, { 'content-type': 'text/plain; charset=utf-8', 'content-length': String(Buffer.byteLength(text)), 'cache-control': 'no-store' }));
          res.end(req.method === 'HEAD' ? undefined : text);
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
    const server = http.createServer({ requestTimeout: this.#o.requestTimeout, headersTimeout: this.#o.headersTimeout, connectionsCheckingInterval: 5_000 }, this.handle);
    endStalled(server);
    markGated(server);
    server.on('upgrade', async (req, socket) => {
      // Node has taken its own listeners off this socket: without one, a client that resets the connection ends the process
      socket.on('error', () => {});
      socket.resume();
      setTimeout(() => socket.destroy(), 2000).unref(); // it may never close its side
      let over = null;
      try {
        over = await this.#limited(req);
      } catch {
        /* refused below all the same */
      }
      if (!over) this.#event('upgrade_rejected', req);
      else if (!over.repeat) this.#event('rate_limited', req);
      if (over) socket.destroy();
      else socket.end('HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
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
