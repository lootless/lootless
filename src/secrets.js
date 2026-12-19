// Secrets: notice when the app is about to send one of its own secrets, and keep them out of its logs.
//
// A bug that leaks memory or configuration (an error page with the environment, a debug endpoint left on, an
// injection that dumps process.env, a template that renders a config object) usually ends in a response or a log
// line. The app knows its secrets: its own key, the values of environment variables named like secrets, and any it is
// given. A response body that contains one, raw or base64 or hex or URL-encoded, is not sent; log lines have them
// replaced with [redacted].
//
// This catches the plain leak, not an attacker who already runs code and encodes or splits the value; it is a tripwire,
// not a boundary.
import { Buffer } from 'node:buffer';

// Names of environment variables that usually hold secrets
// (not PWD, AUTH, or SESSION alone: PWD is the working directory, SSH_AUTH_SOCK a socket path)
const SECRET_NAME = /(^|_)(PASSWORD|PASSWD|PASS|SECRET|SECRETS|TOKEN|API_?KEY|KEY|PRIVATE_?KEY|ACCESS_?KEY|SIGNING_?KEY|CREDENTIALS?|DSN|DATABASE_URL|CONNECTION_STRING)($|_)/i;
const MIN_ENV_LENGTH = 16; // shorter values are too likely to appear in ordinary output
const MIN_VALUE_LENGTH = 8;

/** The forms a secret may take in a response: raw, base64 (at every byte alignment), base64url, hex, URL- and JSON-escaped. */
function forms(bytes) {
  const out = new Set();
  const text = bytes.toString('utf8');
  if (Buffer.from(text, 'utf8').equals(bytes) && !/[\x00-\x08\x0e-\x1f]/.test(text)) {
    out.add(text);
    out.add(encodeURIComponent(text));
    out.add(JSON.stringify(text).slice(1, -1));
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

/** The password in a URL-shaped value (postgres://user:pass@host/db): leaked alone as often as the whole string. */
function urlPassword(value) {
  try {
    const u = new URL(value);
    return u.password ? decodeURIComponent(u.password) : null;
  } catch {
    return null;
  }
}

/**
 * secrets: [{ name, value }] with string or Buffer values. fromEnv: also take environment variables named like
 * secrets (values of at least 16 characters, and the password inside URL-shaped ones).
 * Returns { names, find(text) → name | null, redact(text) → text }.
 */
export function secretScanner({ secrets = [], fromEnv = true, env = process.env } = {}) {
  const entries = [];
  const add = (name, value, minLength) => {
    if (value === undefined || value === null) return;
    const bytes = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8');
    if (bytes.length < minLength) return;
    for (const form of forms(bytes)) entries.push({ name, form });
  };
  for (const { name, value } of secrets) add(name, value, MIN_VALUE_LENGTH);
  if (fromEnv) {
    for (const [name, value] of Object.entries(env)) {
      if (typeof value !== 'string' || !SECRET_NAME.test(name)) continue;
      add(`env ${name}`, value, MIN_ENV_LENGTH);
      const password = urlPassword(value);
      if (password) add(`env ${name} (password)`, password, MIN_VALUE_LENGTH);
    }
  }
  // longest first: a form that contains a shorter one is reported and redacted as itself
  entries.sort((a, b) => b.form.length - a.form.length);
  const names = [...new Set(entries.map((e) => e.name))];
  return {
    names,
    find(text) {
      if (typeof text !== 'string' || text.length < MIN_VALUE_LENGTH) return null;
      for (const e of entries) if (text.includes(e.form)) return e.name;
      return null;
    },
    redact(text) {
      if (typeof text !== 'string') return text;
      let out = text;
      for (const e of entries) if (out.includes(e.form)) out = out.split(e.form).join('[redacted]');
      return out;
    },
  };
}

/** A logger whose string arguments, and Error messages and stacks, have secrets replaced. */
export function redactingLogger(logger, scanner) {
  const clean = (a) => {
    if (typeof a === 'string') return scanner.redact(a);
    if (a instanceof Error) {
      const copy = new Error(scanner.redact(a.message));
      copy.name = a.name;
      copy.stack = scanner.redact(String(a.stack ?? ''));
      if (a.code !== undefined) copy.code = a.code;
      return copy;
    }
    return a;
  };
  const wrapped = Object.create(logger);
  for (const level of ['error', 'warn', 'info', 'log', 'debug']) {
    if (typeof logger[level] === 'function') wrapped[level] = (...args) => logger[level](...args.map(clean));
  }
  return wrapped;
}
