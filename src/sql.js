// Tagged template for preventing SQL injection. Interpolated values always become bound parameters.
// Plain function calls such as sql(userString) are blocked.
import { randomBytes } from 'node:crypto';

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$/;

// Identifiers are quoted when the query is rendered, for its dialect: PostgreSQL and SQLite read "name" as a name,
// but MySQL (without ANSI_QUOTES, the default) reads it as a string literal, so ORDER BY "title" silently sorts by a
// constant. Until then an identifier sits in the text as a marker that no template text can contain (random per process).
const MARK = `\u0000${randomBytes(8).toString('hex')}:`;
const MARKED = new RegExp(`${MARK}([A-Za-z0-9_.]+)\u0000`, 'g');
const render = (text, q) => text.replace(MARKED, (_, name) => name.split('.').map((p) => q + p + q).join('.'));

class Identifier {
  constructor(name, allowed) {
    if (typeof name !== 'string' || !IDENT.test(name)) throw new TypeError('sql.ident: invalid identifier');
    if (typeof allowed === 'string') throw new TypeError('sql.ident: the allow-list must be an array of names, not a string');
    if (allowed !== undefined && !new Set(allowed).has(name)) throw new TypeError('sql.ident: identifier not in allow-list');
    this.name = name;
    this.marked = `${MARK}${name}\u0000`;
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

let rawChunks; // (sql) => its chunks with identifier markers; for the sql tag only

export class Sql {
  #chunks; // length = params.length + 1; identifiers as markers until rendered
  static {
    rawChunks = (q) => q.#chunks;
  }
  constructor(chunks, params) {
    this.#chunks = chunks;
    this.params = params;
  }
  /** The text between parameters, identifiers in double quotes (ANSI). Render with .text or .mysql to run it. */
  get chunks() {
    return this.#chunks.map((c) => render(c, '"'));
  }
  /** PostgreSQL style ($1, $2, ...); identifiers in double quotes */
  get text() {
    return render(this.#chunks.reduce((acc, chunk, i) => `${acc}$${i}${chunk}`), '"');
  }
  /**
   * MySQL/SQLite style (?); identifiers in backticks (MySQL reads "x" as a string; SQLite accepts both). With mysql2, pass
   * it to execute(), not query(): query() substitutes the values into the text on the client.
   */
  get mysql() {
    return render(this.#chunks.join('?'), '`');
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
      const inner = rawChunks(v);
      chunks[chunks.length - 1] += inner[0];
      v.params.forEach((p, j) => {
        params.push(p);
        chunks.push(inner[j + 1]);
      });
    } else if (v instanceof Identifier) {
      chunks[chunks.length - 1] += v.marked;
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
