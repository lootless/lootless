// SQL 인젝션 방지용 태그드 템플릿. 보간값은 항상 바인딩 파라미터가 된다.
// sql(userString) 같은 일반 함수 호출은 막혀 있다.

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$/;

class Identifier {
  constructor(name, allowed) {
    if (typeof name !== 'string' || !IDENT.test(name)) throw new TypeError('sql.ident: invalid identifier');
    if (allowed !== undefined && !new Set(allowed).has(name)) throw new TypeError('sql.ident: identifier not in allow-list');
    this.quoted = name.split('.').map((p) => `"${p}"`).join('.');
  }
}

/**
 * 바인딩 값은 스칼라만 허용한다. 객체·배열을 그대로 넘기면 일부 드라이버(mysqljs 등)가
 * `{a: 1}` → `a = 1` 처럼 SQL 구조로 펼쳐 구조 주입이 된다 (Django CVE-2025-64459와 같은 클래스).
 * 목록은 sql.in([...])을 명시적으로 사용한다.
 */
function checkValue(v) {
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
  if (v instanceof Uint8Array) return v; // Buffer 포함
  if (v === undefined) throw new TypeError('sql: undefined cannot be bound (use null explicitly)');
  throw new TypeError(`sql: values of type ${Array.isArray(v) ? 'array' : t} cannot be bound; use sql.in() for lists`);
}

export class Sql {
  constructor(chunks, params) {
    this.chunks = chunks; // 길이 = params.length + 1
    this.params = params;
  }
  /** PostgreSQL 스타일 ($1, $2, ...) */
  get text() {
    return this.chunks.reduce((acc, chunk, i) => `${acc}$${i}${chunk}`);
  }
  /** MySQL/SQLite 스타일 (?) */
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
 * 테이블/컬럼명. 사용자 입력에서 온다면 allowed 목록을 반드시 넘긴다:
 * sql.ident(ctx.query.sort, ['created_at', 'title'])
 */
sql.ident = (name, allowed) => new Identifier(name, allowed);

/** IN (...) 목록 */
sql.in = (list) => {
  if (!Array.isArray(list) || list.length === 0) throw new TypeError('sql.in: expected a non-empty array');
  if (list.length > 1000) throw new TypeError('sql.in: too many items (max 1000)');
  return new Sql(['(', ...Array(list.length - 1).fill(', '), ')'], list.map(checkValue));
};
