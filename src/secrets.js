// Secrets: notice when the app is about to send one of its own secrets, and keep them out of its logs.
//
// A bug that leaks memory or configuration (an error page with the environment, a debug endpoint left on, an
// injection that dumps process.env, a template that renders a config object) usually ends in a response or a log
// line. The app knows its secrets: its own key, the values of environment variables named like secrets, and any it is
// given. A response that contains one, raw or encoded, is reported (secret_leak); log lines have them replaced with
// [redacted].
//
// A tripwire, not a boundary: code an attacker already runs can encode or split a value. Blocking is opt-in and only
// for secrets nobody can guess (the app's key and values given explicitly): blocking on a guessable value turns a page
// that echoes input into an oracle (send candidates, watch for the 500), and blocking on names that look secret breaks
// pages that legitimately show public keys.
import { Buffer } from 'node:buffer';
import { safeJsonStringify, escapeHtml } from './html.js';

// Names of environment variables that usually hold secrets (PGPASSWORD and MYSQL_PWD included; not PWD alone, which
// is the working directory, nor AUTH or SESSION alone, which name sockets and ids)
const SECRET_NAME = /(PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|PRIVATE_?KEY|API_?KEY|ACCESS_?KEY|SIGNING_?KEY|CREDENTIAL|WEBHOOK|SALT|DSN)|_(KEY|PWD|PASS)$/i;
// ...unless the name says the value is meant to be public
const PUBLIC_NAME = /(PUBLIC|PUBLISHABLE|SITE_?KEY|_ISSUER$)/i;
const MIN_ENV_LENGTH = 16; // shorter values are too likely to appear in ordinary output
const MIN_URL_PASSWORD = 12;
const MIN_VALUE_LENGTH = 8;

/**
 * The forms a secret may take in a response: raw, as escaped by ctx.json (safeJsonStringify) and html (escapeHtml),
 * URL- and JSON-escaped, hex, and base64 / base64url at every byte alignment.
 */
function forms(bytes) {
  const out = new Set();
  const text = bytes.toString('utf8');
  if (Buffer.from(text, 'utf8').equals(bytes) && !/[\x00-\x08\x0e-\x1f]/.test(text)) {
    out.add(text);
    // URL-escaped as encodeURIComponent does it, with !'()* too (RFC 3986), in lower-case hex, and as a form is
    const uri = encodeURIComponent(text.toWellFormed());
    const strict = uri.replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
    const url = new URL('http://localhost');
    url.password = text; // as a connection string built with URL holds it
    for (const u of [uri, strict, new URLSearchParams({ a: text }).toString().slice(2), url.password]) {
      out.add(u);
      out.add(u.replace(/%[0-9A-F]{2}/g, (h) => h.toLowerCase()));
    }
    const json = JSON.stringify(text).slice(1, -1);
    out.add(json);
    out.add(JSON.stringify(json).slice(1, -1)); // JSON inside JSON, as in a logged body
    out.add(safeJsonStringify(text).slice(1, -1));
    out.add(escapeHtml(text));
    // as other escapers write it: a backtick left alone, and &#34; for the quote (ejs)
    const other = escapeHtml(text).replaceAll('&#96;', '`');
    out.add(other);
    out.add(other.replaceAll('&quot;', '&#34;'));
  }
  out.add(bytes.toString('hex'));
  out.add(bytes.toString('hex').toUpperCase());
  for (const enc of ['base64', 'base64url']) {
    for (let k = 0; k < 3; k++) {
      // the secret's bytes inside a larger encoded blob: only the 4-character groups made of its own bytes are stable
      const b64 = Buffer.concat([Buffer.alloc(k), bytes]).toString(enc);
      const start = Math.ceil(k / 3) * 4;
      const end = Math.floor((k + bytes.length) / 3) * 4;
      if (end - start >= 12) out.add(b64.slice(start, end));
    }
  }
  return [...out].filter((f) => f.length >= MIN_VALUE_LENGTH);
}

/** The password in a URL-shaped value (postgres://user:pass@host/db, redis://:pass@host): as written there, and decoded. */
function urlPasswords(value) {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return [];
  const found = new Set();
  try {
    const { password } = new URL(value);
    if (!password) return [];
    found.add(password);
    found.add(/^[^/?#]*\/\/[^/?#]*?:([^/?#]*)@/.exec(value)?.[1]);
  } catch {
    // what drivers take and URL does not: several hosts, none, or a password with "/" or "#" as it is. It ends at an
    // "@": the first, or the last when it holds one.
    const rest = /^[^/]*\/\/[^:@/?#]*:(.*)$/s.exec(value)?.[1] ?? '';
    for (const end of [rest.indexOf('@'), rest.lastIndexOf('@')]) if (end > 0) found.add(rest.slice(0, end));
  }
  found.delete(undefined);
  for (const password of [...found]) {
    try {
      found.add(decodeURIComponent(password));
    } catch {
      /* a "%" that encodes nothing: as written, then */
    }
  }
  return [...found];
}

/**
 * secrets: [{ name, value, blockable }] with string or Buffer values. fromEnv: also take environment variables named
 * like secrets (values of at least 16 characters; never blockable), and the password inside any URL-shaped value.
 * Returns { names, find(text) → { name, blockable } | null, redact(text) → text }.
 */
export function secretScanner({ secrets = [], fromEnv = true, env = process.env } = {}) {
  const entries = [];
  const add = (name, value, minLength, blockable) => {
    if (value === undefined || value === null) return;
    const bytes = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
    if (bytes.length < minLength) return;
    for (const form of forms(bytes)) entries.push({ name, form, blockable });
  };
  for (const { name, value, blockable = true } of secrets) add(name, value, MIN_VALUE_LENGTH, blockable);
  if (fromEnv) {
    for (const [name, value] of Object.entries(env)) {
      if (typeof value !== 'string') continue;
      if (SECRET_NAME.test(name) && !PUBLIC_NAME.test(name)) add(`env ${name}`, value, MIN_ENV_LENGTH, false);
      for (const password of urlPasswords(value)) add(`env ${name} (password)`, password, MIN_URL_PASSWORD, false);
    }
  }
  // longest first: a form that contains a shorter one is reported and redacted as itself
  entries.sort((a, b) => b.form.length - a.form.length);
  const names = [...new Set(entries.map((e) => e.name))];
  return {
    names,
    find(text) {
      if (typeof text !== 'string' || text.length < MIN_VALUE_LENGTH) return null;
      let hit = null;
      for (const e of entries) {
        if (!text.includes(e.form)) continue;
        if (e.blockable) return { name: e.name, blockable: true };
        hit ??= { name: e.name, blockable: false };
      }
      return hit;
    },
    redact(text) {
      if (typeof text !== 'string') return text;
      let out = text;
      for (const e of entries) if (out.includes(e.form)) out = out.split(e.form).join('[redacted]');
      return out;
    },
    /** A matcher for one streamed body (src/app.js): see streamMatcher. */
    stream: (options) => streamMatcher(entries, options),
  };
}

/**
 * Checks a body written in chunks, with bounded memory. Each chunk is checked together with the end of what came
 * before (one byte less than the longest form), so a secret split across writes is found, once. The last `hold`
 * bytes of what was pushed are held back until flush() (the caller flushes on the next turn of the event loop) or the
 * next push: a secret split across writes made in one turn is found before any of it is sent. What is held never
 * depends on the content, so the timing and framing of a stream say nothing about the secrets (holding only what
 * looked like the start of one did: a client could read a secret byte by byte from when its own echoed guesses
 * arrived). Holding is only for blocking (`hold: true`, and a blockable secret to block): a report needs only the
 * look back. The length held is rounded up (256 bytes at least, then powers of two), so how a stream is split does
 * not tell the length of a secret either. push(chunk) returns { hit, send }: the first secret found in the new bytes
 * (or null), and the bytes that may be sent now. flush() returns { send }.
 */
function streamMatcher(entries, { hold: holding = false } = {}) {
  const forms = entries.map((e) => ({ name: e.name, blockable: e.blockable, bytes: Buffer.from(e.form, 'utf8') }));
  const keep = Math.max(0, ...forms.map((f) => f.bytes.length - 1));
  const longestBlockable = Math.max(0, ...forms.filter((f) => f.blockable).map((f) => f.bytes.length - 1));
  let hold = 0;
  if (holding && longestBlockable) for (hold = 256; hold < longestBlockable; hold *= 2);
  const look = Math.max(keep, hold);
  let before = Buffer.alloc(0); // the last `look` bytes pushed, sent or held
  let held = 0; // how many bytes at the end of `before` are not sent yet
  // a form that ends in data[fresh..]: one found earlier is not found again
  const find = (data, fresh) => {
    let hit = null;
    for (const f of forms) {
      if (data.length < f.bytes.length || data.indexOf(f.bytes, Math.max(0, fresh - f.bytes.length + 1)) === -1) continue;
      if (f.blockable) return { name: f.name, blockable: true };
      hit ??= { name: f.name, blockable: false };
    }
    return hit;
  };
  return {
    push(chunk) {
      const data = before.length ? Buffer.concat([before, chunk]) : chunk;
      const hit = forms.length ? find(data, before.length) : null;
      const cut = Math.max(before.length - held, data.length - hold);
      const send = data.subarray(before.length - held, cut);
      held = data.length - cut;
      before = Buffer.from(data.subarray(Math.max(0, data.length - look)));
      return { hit, send };
    },
    flush() {
      const send = before.subarray(before.length - held);
      held = 0;
      return { send };
    },
  };
}

const isPlain = (v) => v !== null && typeof v === 'object' && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);

// how much of a logged object is looked at: deeper than MAX_DEPTH, or past MAX_NODES values in one call (all the
// objects and errors in it together), a value is logged as '[not inspected]', never as it was
const MAX_DEPTH = 6;
const MAX_NODES = 10_000;
const NOT_INSPECTED = '[not inspected]';

const context = () => ({ left: MAX_NODES, seen: new Map() });
const define = (o, k, value) => Object.defineProperty(o, k, { value, writable: true, enumerable: true, configurable: true });

/**
 * A value as it may be logged: strings redacted; errors, plain objects, and arrays copied with theirs; the classes
 * that commonly carry a secret (URL, URLSearchParams, Headers, Map, Set, a boxed string) turned into what they show.
 */
function redactValue(v, scanner, depth, ctx) {
  if (typeof v === 'string') return scanner.redact(v);
  if (v === null || typeof v !== 'object') return v;
  if (v instanceof Error) return redactError(v, scanner, depth, ctx);
  if (isPlain(v) || Array.isArray(v)) return redactPlain(v, scanner, depth, ctx);
  if (v instanceof URL || v instanceof URLSearchParams) {
    const text = String(v);
    const clean = scanner.redact(text);
    return clean === text ? v : clean; // a URL with a password in it becomes its redacted text
  }
  if (typeof Headers !== 'undefined' && v instanceof Headers) return redactPlain(Object.fromEntries(v), scanner, depth, ctx);
  if (v instanceof String) return scanner.redact(String(v));
  if (v instanceof Map || v instanceof Set) {
    if (depth > MAX_DEPTH || ctx.left <= 0) return NOT_INSPECTED;
    const out = v instanceof Map ? new Map() : new Set();
    for (const entry of v) {
      if (--ctx.left < 0) break;
      if (v instanceof Map) out.set(redactValue(entry[0], scanner, depth + 1, ctx), redactValue(entry[1], scanner, depth + 1, ctx));
      else out.add(redactValue(entry, scanner, depth + 1, ctx));
    }
    return out;
  }
  return v; // other class instances (a Buffer, a Date, the app's own): as they are
}

/** A copy of a plain object or array with its values redacted; circular references kept as such. */
function redactPlain(obj, scanner, depth, ctx = context()) {
  if (ctx.seen.has(obj)) return ctx.seen.get(obj);
  if (depth > MAX_DEPTH || ctx.left <= 0) return NOT_INSPECTED;
  const array = Array.isArray(obj);
  const out = array ? [] : Object.getPrototypeOf(obj) === null ? Object.create(null) : {};
  ctx.seen.set(obj, out);
  if (array) {
    // by index, up to the budget: a sparse array of length 2^32 - 1 is not walked
    const n = obj.length;
    let i = 0;
    for (; i < n && ctx.left > 0; i++, ctx.left--) out[i] = redactValue(obj[i], scanner, depth + 1, ctx);
    if (i < n) out.push(`${NOT_INSPECTED}: ${n - i} more`);
    return out;
  }
  let more = 0;
  // for...in, not Object.keys: the keys past the budget are counted, not collected
  for (const k in obj) {
    if (!Object.hasOwn(obj, k)) continue;
    if (ctx.left <= 0) {
      more++;
      continue;
    }
    ctx.left--;
    // defined, not assigned: a "__proto__" key from JSON.parse stays a key, not the copy's prototype
    define(out, scanner.redact(k), redactValue(obj[k], scanner, depth + 1, ctx));
  }
  if (more) define(out, NOT_INSPECTED, `${more} more`);
  return out;
}

/** A copy of an error with its message, stack, and properties redacted; class, cause, and errors kept. */
function redactError(err, scanner, depth = 0, ctx = context()) {
  if (ctx.seen.has(err)) return ctx.seen.get(err);
  if (depth > MAX_DEPTH || ctx.left <= 0) return NOT_INSPECTED;
  const copy = Object.create(Object.getPrototypeOf(err));
  ctx.seen.set(err, copy);
  for (const key of Reflect.ownKeys(err)) {
    let d = Object.getOwnPropertyDescriptor(err, key);
    // stack is an accessor on V8 errors, and reads nothing on a copy: copied as its value
    if (!('value' in d)) d = { value: err[key], writable: true, configurable: true, enumerable: d.enumerable };
    ctx.left--;
    d.value = redactValue(d.value, scanner, depth + 1, ctx); // e.g. axios: err.config.headers.Authorization
    Object.defineProperty(copy, typeof key === 'string' ? scanner.redact(key) : key, d);
  }
  return copy;
}

/**
 * A logger whose string arguments, errors (message, stack, string properties, causes), and plain objects and arrays
 * (their strings, a bounded depth and size) have secrets replaced. Class instances are passed through. child()
 * loggers are wrapped too.
 */
export function redactingLogger(logger, scanner) {
  const clean = (a) => redactValue(a, scanner, 0, context());
  // The proxy's target is an empty object, not the logger: a frozen logger's methods are non-configurable, and a proxy
  // may not return anything else for those (listen() threw). Every access goes to the real logger.
  return new Proxy(Object.create(null), {
    get(_, prop) {
      const v = Reflect.get(logger, prop, logger);
      if (typeof v !== 'function') return v;
      if (prop === 'child') return (...args) => redactingLogger(v.apply(logger, args), scanner);
      if (['error', 'warn', 'info', 'log', 'debug', 'trace', 'fatal'].includes(prop)) return (...args) => v.apply(logger, args.map(clean));
      return v.bind(logger);
    },
    set(_, prop, value) {
      return Reflect.set(logger, prop, value); // logger.level = ... reaches the real logger
    },
    has(_, prop) {
      return prop in logger;
    },
  });
}
