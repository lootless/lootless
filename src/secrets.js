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
    out.add(encodeURIComponent(text));
    out.add(JSON.stringify(text).slice(1, -1));
    out.add(safeJsonStringify(text).slice(1, -1));
    out.add(escapeHtml(text));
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

/** The password in a URL-shaped value (postgres://user:pass@host/db, redis://:pass@host). */
function urlPassword(value) {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return null;
  try {
    const u = new URL(value);
    return u.password ? decodeURIComponent(u.password) : null;
  } catch {
    return null;
  }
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
      const password = urlPassword(value);
      if (password) add(`env ${name} (password)`, password, MIN_URL_PASSWORD, false);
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
  };
}

const isPlain = (v) => v !== null && typeof v === 'object' && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);

// how much of a logged object is looked at: deeper than MAX_DEPTH, or past MAX_NODES values in one call, a value is
// logged as '[not inspected]' rather than passed through unredacted
const MAX_DEPTH = 6;
const MAX_NODES = 10_000;

/**
 * A copy of a plain object or array with its strings redacted (errors inside it as redactError does), circular
 * references kept as such. Class instances other than errors (a Map, a Buffer, a Date) are passed as they are.
 */
function redactPlain(obj, scanner, depth, budget = { left: MAX_NODES }, seen = new Map()) {
  if (seen.has(obj)) return seen.get(obj);
  if (depth > MAX_DEPTH || budget.left <= 0) return '[not inspected]';
  const out = Array.isArray(obj) ? [] : isPlain(obj) && Object.getPrototypeOf(obj) === null ? Object.create(null) : {};
  seen.set(obj, out);
  const keys = Array.isArray(obj) ? obj.keys() : Object.keys(obj);
  for (const k of keys) {
    if (--budget.left < 0) {
      out[k] = '[not inspected]';
      continue;
    }
    const v = obj[k];
    out[k] = typeof v === 'string' ? scanner.redact(v) : v instanceof Error ? redactError(v, scanner, depth + 1) : isPlain(v) || Array.isArray(v) ? redactPlain(v, scanner, depth + 1, budget, seen) : v;
  }
  return out;
}

/** A copy of an error with its message, stack, and string properties redacted; class, cause, and errors kept. */
function redactError(err, scanner, depth = 0) {
  if (depth > 5) return err;
  const copy = Object.create(Object.getPrototypeOf(err));
  for (const key of Reflect.ownKeys(err)) {
    let d = Object.getOwnPropertyDescriptor(err, key);
    // stack is an accessor on V8 errors, and reads nothing on a copy: copied as its value
    if (!('value' in d)) d = { value: err[key], writable: true, configurable: true, enumerable: d.enumerable };
    {
      let v = d.value;
      if (typeof v === 'string') v = scanner.redact(v);
      else if (v instanceof Error) v = redactError(v, scanner, depth + 1);
      else if (isPlain(v) || Array.isArray(v)) v = redactPlain(v, scanner, depth + 1); // e.g. axios: err.config.headers.Authorization
      else if (key === 'errors' && Array.isArray(v)) v = v.map((e) => (e instanceof Error ? redactError(e, scanner, depth + 1) : e));
      d.value = v;
    }
    Object.defineProperty(copy, key, d);
  }
  return copy;
}

/**
 * A logger whose string arguments, errors (message, stack, string properties, causes), and plain objects and arrays
 * (their strings, a bounded depth and size) have secrets replaced. Class instances are passed through. child()
 * loggers are wrapped too.
 */
export function redactingLogger(logger, scanner) {
  const clean = (a) => (typeof a === 'string' ? scanner.redact(a) : a instanceof Error ? redactError(a, scanner) : isPlain(a) || Array.isArray(a) ? redactPlain(a, scanner, 0) : a);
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
