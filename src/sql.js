// Tagged template for preventing SQL injection. Interpolated values always become bound parameters.
// Plain function calls such as sql(userString) are blocked.

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$/;

class Identifier {
  constructor(name, allowed) {
    if (typeof name !== 'string' || !IDENT.test(name)) throw new TypeError('sql.ident: invalid identifier');
    if (allowed !== undefined && !new Set(allowed).has(name)) throw new TypeError('sql.ident: identifier not in allow-list');
    this.quoted = name.split('.').map((p) => `"${p}"`).join('.');
  }
}

/**
 * Only scalars are allowed as bound values. Passing objects/arrays directly lets some drivers (mysqljs, etc.)
 * expand them into SQL structure, e.g. `{a: 1}` → `a = 1`, causing structure injection (same class as Django CVE-2025-64459).
 * For lists, use sql.in([...]) explicitly.
 */
export function checkValue(v) {
  const t = typeof v;
  if (v === null || t === 'string' || t === 'boolean' || t === 'bigint') return v;
  if (t === 'number') {
    if (!Number.isFinite(v)) throw new TypeError('sql: non-finite number cannot be bound');
    return v;
  }
  if (v instanceof Date) {
    if (Number.isNaN(v.getTime())) throw new TypeError('sql: invalid Date cannot be bound');
    return v;
  }
  if (v instanceof Uint8Array) return v; // includes Buffer
  if (v === undefined) throw new TypeError('sql: undefined cannot be bound (use null explicitly)');
  throw new TypeError(`sql: values of type ${Array.isArray(v) ? 'array' : t} cannot be bound; use sql.in() for lists`);
}

export class Sql {
  constructor(chunks, params) {
    this.chunks = chunks; // length = params.length + 1
    this.params = params;
  }
  /** PostgreSQL style ($1, $2, ...) */
  get text() {
    return this.chunks.reduce((acc, chunk, i) => `${acc}$${i}${chunk}`);
  }
  /** MySQL/SQLite style (?) */
  get mysql() {
    return this.chunks.join('?');
  }
  get values() {
    return [...this.params];
  }
}

export function sql(strings, ...values) {
  if (!Array.isArray(strings) || !Array.isArray(strings.raw)) {
    throw new TypeError('sql must be used as a tagged template: sql`SELECT ... WHERE id = ${id}`');
  }
  const chunks = [strings[0]];
  const params = [];
  values.forEach((v, i) => {
    if (v instanceof Sql) {
      chunks[chunks.length - 1] += v.chunks[0];
      v.params.forEach((p, j) => {
        params.push(p);
        chunks.push(v.chunks[j + 1]);
      });
    } else if (v instanceof Identifier) {
      chunks[chunks.length - 1] += v.quoted;
    } else {
      params.push(checkValue(v));
      chunks.push('');
    }
    chunks[chunks.length - 1] += strings[i + 1];
  });
  return new Sql(chunks, params);
}

/**
 * Table/column name. If it comes from user input, always pass the allowed list:
 * sql.ident(ctx.query.sort, ['created_at', 'title'])
 */
sql.ident = (name, allowed) => new Identifier(name, allowed);

/** IN (...) list */
sql.in = (list) => {
  if (!Array.isArray(list) || list.length === 0) throw new TypeError('sql.in: expected a non-empty array');
  if (list.length > 1000) throw new TypeError('sql.in: too many items (max 1000)');
  return new Sql(['(', ...Array(list.length - 1).fill(', '), ')'], list.map(checkValue));
};
