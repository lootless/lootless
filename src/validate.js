// Minimal schema validator. Principles:
//  - Undefined fields are rejected by default (prevents mass assignment)
//  - Strings have a default max length of 1000 (no unbounded input)
//  - Duplicate query parameters are rejected (prevents HTTP parameter pollution)
//  - Error messages never echo input values

export class ValidationError extends Error {
  constructor(issues) {
    super('Invalid input');
    this.issues = issues;
  }
}

const INVALID = Symbol('invalid');

/** A field name as the least exact parsers compare it: without case (as Unicode folds it), "_", or "-" (user_name, userName). */
export const foldName = (name) => name.toUpperCase().toLowerCase().replace(/[_-]/g, '');

function issue(ctx, path, message) {
  ctx.issues.push({ path: path || '(root)', message });
  return INVALID;
}

const join = (base, key) => (base ? `${base}.${key}` : String(key));

export class Schema {
  constructor(check) {
    this._check = check;
    this._optional = false;
    this._default = undefined;
  }
  #clone() {
    return Object.assign(Object.create(Object.getPrototypeOf(this)), this);
  }
  optional() {
    const c = this.#clone();
    c._optional = true;
    return c;
  }
  default(value) {
    // copied per request (structuredClone): check now that it can be, instead of failing every request later
    if (value !== null && typeof value === 'object') {
      try {
        structuredClone(value);
      } catch {
        throw new TypeError('[lootless] .default(): the value cannot be copied per request (use a function returning a fresh value)');
      }
    }
    const c = this.#clone();
    c._optional = true;
    c._default = value;
    return c;
  }
  _run(value, path, ctx) {
    const empty = value === undefined || (ctx.coerce && value === '');
    if (empty) {
      // a default array or object is copied: one shared instance would carry one request's changes into the next
      if (this._optional) return typeof this._default === 'function' ? this._default() : this._default !== null && typeof this._default === 'object' ? structuredClone(this._default) : this._default;
      return issue(ctx, path, 'required');
    }
    return this._check(value, path, ctx);
  }
}

const notArray = (v, p, c) => (Array.isArray(v) ? issue(c, p, c.coerce ? 'duplicate parameter' : 'unexpected array') : null);

/** Limits are checked when a schema is built: NaN (an unset env var through Number()) would turn a limit off silently. */
function limits(what, min, max, { integer = true, floor = 0 } = {}) {
  for (const [name, v] of [['min', min], ['max', max]]) {
    if (typeof v !== 'number' || Number.isNaN(v) || (integer && !Number.isSafeInteger(v)) || v < floor) throw new TypeError(`[lootless] ${what}: ${name} must be ${integer ? 'an integer' : 'a number'} >= ${floor} (got ${v})`);
  }
  if (min > max) throw new TypeError(`[lootless] ${what}: min (${min}) is greater than max (${max})`);
}

function string({ min = 0, max = 1000, pattern, trim = true } = {}) {
  limits('s.string', min, max);
  if (pattern !== undefined && !(pattern instanceof RegExp)) throw new TypeError('[lootless] s.string: pattern must be a RegExp');
  return new Schema((v, p, c) => {
    if (notArray(v, p, c)) return INVALID;
    if (typeof v !== 'string') return issue(c, p, 'expected string');
    if (trim && !c.asSent) v = v.trim();
    // NUL, and lone surrogates (not valid UTF-16: they break encodeURIComponent, cookies, and many encoders downstream)
    if (v.includes('\0') || !v.isWellFormed()) return issue(c, p, 'invalid characters');
    if (v.length < min) return issue(c, p, `must be at least ${min} characters`);
    if (v.length > max) return issue(c, p, `must be at most ${max} characters`);
    if (pattern) {
      pattern.lastIndex = 0;
      if (!pattern.test(v)) return issue(c, p, 'invalid format');
    }
    return v;
  });
}

function number({ min = -Number.MAX_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER, int = false } = {}) {
  limits(int ? 's.int' : 's.number', min, max, { integer: false, floor: -Infinity });
  return new Schema((v, p, c) => {
    if (notArray(v, p, c)) return INVALID;
    if (c.coerce && typeof v === 'string' && /^-?\d{1,16}(\.\d{1,16})?$/.test(v)) v = Number(v);
    if (typeof v !== 'number' || !Number.isFinite(v)) return issue(c, p, 'expected number');
    if (int && !Number.isSafeInteger(v)) return issue(c, p, 'expected integer');
    if (v < min || v > max) return issue(c, p, `must be between ${min} and ${max}`);
    return v;
  });
}

function boolean() {
  return new Schema((v, p, c) => {
    if (notArray(v, p, c)) return INVALID;
    if (c.coerce && typeof v === 'string') {
      if (['true', '1', 'on'].includes(v)) return true;
      if (['false', '0', 'off'].includes(v)) return false;
    }
    return typeof v === 'boolean' ? v : issue(c, p, 'expected boolean');
  });
}

function enumOf(values) {
  // a string is iterable: s.enum('admin') allowed 'a', 'd', ... instead of 'admin'
  if (!Array.isArray(values) || values.length === 0) throw new TypeError('[lootless] s.enum: expected a non-empty array of values');
  const allowed = [...values];
  return new Schema((v, p, c) => {
    if (notArray(v, p, c)) return INVALID;
    return allowed.includes(v) ? v : issue(c, p, `must be one of: ${allowed.join(', ')}`);
  });
}

function array(item, { min = 0, max = 100 } = {}) {
  limits('s.array', min, max);
  const itemSchema = toSchema(item);
  return new Schema((v, p, c) => {
    if (c.coerce && !Array.isArray(v)) v = [v];
    if (!Array.isArray(v)) return issue(c, p, 'expected array');
    if (v.length < min || v.length > max) return issue(c, p, `must contain ${min}-${max} items`);
    const out = [];
    let bad = false;
    v.forEach((x, i) => {
      const r = itemSchema._run(x, `${p}[${i}]`, c);
      if (r === INVALID) bad = true;
      else out.push(r);
    });
    return bad ? INVALID : out;
  });
}

function object(shape, { unknown = 'reject' } = {}) {
  if (unknown !== 'reject' && unknown !== 'strip') throw new TypeError(`[lootless] s.object: unknown must be 'reject' or 'strip' (got ${JSON.stringify(unknown)})`);
  const entries = Object.entries(shape).map(([k, sch]) => [k, toSchema(sch)]);
  const keys = new Set(entries.map(([k]) => k));
  const folded = new Set(entries.map(([k]) => foldName(k)));
  const schema = new Schema((v, p, c) => {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) return issue(c, p, 'expected object');
    let bad = false;
    const out = {};
    for (const [k, sch] of entries) {
      const r = sch._run(Object.hasOwn(v, k) ? v[k] : undefined, join(p, k), c);
      if (r === INVALID) bad = true;
      else if (r !== undefined) out[k] = r;
    }
    if (unknown === 'reject') {
      for (const k of Object.keys(v)) {
        if (!keys.has(k)) {
          issue(c, join(p, k.slice(0, 50)), 'unknown field');
          bad = true;
        }
      }
    } else if (c.asSent) {
      // unknown fields go on to the app, some of which read a field without its case (Go, .NET) or as user_name for
      // userName (protobuf): not one that reads like a declared field
      for (const k of Object.keys(v)) {
        if (!keys.has(k) && folded.has(foldName(k))) {
          issue(c, join(p, k.slice(0, 50)), 'reads like a declared field');
          bad = true;
        }
      }
    }
    return bad ? INVALID : out;
  });
  schema.fields = keys;
  return schema;
}

const EMAIL = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const s = {
  string,
  number,
  int: (o = {}) => number({ ...o, int: true }),
  boolean,
  enum: enumOf,
  array,
  object,
  email: () => string({ max: 254, pattern: EMAIL }),
  uuid: () => string({ max: 36, pattern: UUID }),
};

/** Accepts either a Schema or the shorthand { key: Schema }. */
export function toSchema(x) {
  if (x instanceof Schema) return x;
  if (x && typeof x === 'object') return object(x);
  throw new TypeError(`[lootless] expected a schema (s.*) or an object shape (got ${x === null ? 'null' : typeof x})`);
}

/** asSent: check a value that goes on as it is (Shield), instead of the cleaned copy this returns: strings are not trimmed first. */
export function validate(schema, value, { coerce = false, asSent = false } = {}) {
  const ctx = { issues: [], coerce, asSent };
  const result = toSchema(schema)._run(value, '', ctx);
  if (ctx.issues.length) throw new ValidationError(ctx.issues.slice(0, 20));
  return result;
}
