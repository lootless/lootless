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

function string({ min = 0, max = 1000, pattern, trim = true } = {}) {
  return new Schema((v, p, c) => {
    if (notArray(v, p, c)) return INVALID;
    if (typeof v !== 'string') return issue(c, p, 'expected string');
    if (trim) v = v.trim();
    if (v.includes('\0')) return issue(c, p, 'invalid characters');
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
  const allowed = [...values];
  return new Schema((v, p, c) => {
    if (notArray(v, p, c)) return INVALID;
    return allowed.includes(v) ? v : issue(c, p, `must be one of: ${allowed.join(', ')}`);
  });
}

function array(item, { min = 0, max = 100 } = {}) {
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
  const entries = Object.entries(shape).map(([k, sch]) => [k, toSchema(sch)]);
  const keys = new Set(entries.map(([k]) => k));
  return new Schema((v, p, c) => {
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
    }
    return bad ? INVALID : out;
  });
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
  throw new TypeError('Expected a schema (s.*) or an object shape');
}

export function validate(schema, value, { coerce = false } = {}) {
  const ctx = { issues: [], coerce };
  const result = toSchema(schema)._run(value, '', ctx);
  if (ctx.issues.length) throw new ValidationError(ctx.issues.slice(0, 20));
  return result;
}
