// CORS, allow-list only. Same-origin remains the default (no cors option = no CORS headers).
//
// Lessons from the research: Hono's CORS middleware reflected any Origin while allowing credentials, and reflected
// or pattern-matched origins are a recurring bug. So:
// - origins are exact strings (scheme://host[:port]), validated at startup; no patterns, no reflection
// - '*' is allowed only alone and only without credentials (the dangerous combination cannot be configured)
// - 'null' origins are never allowed
import { positiveInt } from './ratelimit.js';

const KEYS = new Set(['origins', 'credentials', 'methods', 'headers', 'maxAge']);
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']);
const HEADER = /^[a-z0-9-]{1,64}$/;

export function compileCors(options, dev) {
  if (options === undefined) return null;
  if (!options || typeof options !== 'object') throw new TypeError('[lootless] cors must be an options object');
  for (const k of Object.keys(options)) if (!KEYS.has(k)) throw new Error(`[lootless] unknown option "cors.${k}"`);
  const credentials = options.credentials === true;
  if (options.credentials !== undefined && typeof options.credentials !== 'boolean') throw new TypeError('[lootless] cors.credentials must be a boolean');
  if (!Array.isArray(options.origins) || options.origins.length === 0) throw new TypeError('[lootless] cors.origins must be a non-empty array');

  let any = false;
  const origins = new Set();
  for (const o of options.origins) {
    if (o === '*') {
      if (options.origins.length !== 1) throw new Error("[lootless] cors: '*' must be the only origin");
      if (credentials) throw new Error("[lootless] cors: '*' cannot be combined with credentials");
      any = true;
      continue;
    }
    let u;
    try {
      u = new URL(o);
    } catch {
      throw new Error(`[lootless] cors: invalid origin "${o}"`);
    }
    const localhost = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname);
    if (u.protocol !== 'https:' && !(dev && localhost && u.protocol === 'http:')) throw new Error(`[lootless] cors: origin must be https: "${o}"`);
    if (u.origin !== o) throw new Error(`[lootless] cors: origin must be exactly scheme://host[:port] with no path: "${o}"`);
    origins.add(o);
  }

  const methods = (options.methods ?? ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']).map((m) => String(m).toUpperCase());
  for (const m of methods) if (!METHODS.has(m)) throw new Error(`[lootless] cors: unsupported method "${m}"`);
  const headers = (options.headers ?? ['content-type', 'authorization', 'x-csrf-token']).map((h) => String(h).toLowerCase());
  for (const h of headers) if (!HEADER.test(h)) throw new Error(`[lootless] cors: invalid header name "${h}"`);
  const maxAge = positiveInt('cors.maxAge', options.maxAge ?? 600);
  if (maxAge > 86_400) throw new Error('[lootless] cors.maxAge must be at most 86400');

  return Object.freeze({ any, origins, credentials, methods: new Set(methods), headers: new Set(headers), maxAge });
}

export function isAllowedOrigin(cors, origin) {
  return Boolean(cors && origin && origin !== 'null' && (cors.any || cors.origins.has(origin)));
}

/**
 * Adds CORS response headers. Returns true if the request was a preflight that has been answered.
 */
export function applyCors(cors, req, res) {
  const origin = req.headers.origin;
  if (!cors) return false;
  // Always: a response cached for a request without Origin (no CORS headers) must not be served to one with it
  const vary = res.getHeader('Vary');
  if (!vary) res.setHeader('Vary', 'Origin');
  else if (!String(vary).split(',').some((v) => v.trim().toLowerCase() === 'origin')) res.setHeader('Vary', `${vary}, Origin`);
  if (origin === undefined) return false;
  const allowed = isAllowedOrigin(cors, origin);
  const preflight = req.method === 'OPTIONS' && req.headers['access-control-request-method'] !== undefined;
  if (allowed) {
    res.setHeader('Access-Control-Allow-Origin', cors.any ? '*' : origin);
    if (cors.credentials) res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  if (!preflight) return false;
  // Preflight: answer only what is configured. Anything else gets a bare 204 and the browser blocks the request.
  const method = String(req.headers['access-control-request-method']).toUpperCase();
  const requested = String(req.headers['access-control-request-headers'] ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (allowed && cors.methods.has(method) && requested.every((h) => cors.headers.has(h))) {
    res.setHeader('Access-Control-Allow-Methods', [...cors.methods].join(', '));
    if (requested.length) res.setHeader('Access-Control-Allow-Headers', requested.join(', '));
    res.setHeader('Access-Control-Max-Age', String(cors.maxAge));
  } else {
    res.removeHeader('Access-Control-Allow-Origin');
    res.removeHeader('Access-Control-Allow-Credentials');
  }
  res.statusCode = 204;
  res.end();
  return true;
}
