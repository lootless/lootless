// ctx.query and ctx.body hold only input that passed the route's schema: without one they are empty, and a handler that
// reads ctx.body.title gets undefined with no word why. In development they warn instead, once per route, with the
// schema to add, guessed from the request that came in. Production keeps plain empty objects (src/app.js decides).
import { withHint, SEE, FIX_LINE } from './hints.js';

const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;
const MAX_FIELDS = 8;
const PRINTABLE = /^[\x20-\x7e]{1,64}$/;
// a name in a log line: quoted, and anything but printable ASCII as \uXXXX (U+2028 or a bidi control would forge a line)
const quote = (k) => JSON.stringify(String(k).slice(0, 64)).replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
// read by JSON.stringify, await, and test runners: not the handler asking for a field
const NOT_FIELDS = new Set(['then', 'toJSON', 'asymmetricMatch', '$$typeof', 'nodeType']);

/**
 * A schema, as source text, for a value as it arrived. Query strings and forms are text and validated with coercion,
 * so '2' suggests s.int() and 'true' s.boolean(); JSON keeps its types.
 */
export function schemaFor(value, text, depth = 0) {
  // one level of nesting is described; deeper (an array of arrays of ...) is left for the developer
  if (Array.isArray(value)) return `s.array(${value.length && depth < 1 ? schemaFor(value[0], text, depth + 1) : 's.string()'})`;
  if (typeof value === 'string') {
    if (text && /^-?\d{1,15}$/.test(value)) return 's.int()';
    if (text && (value === 'true' || value === 'false')) return 's.boolean()';
    return 's.string()';
  }
  if (typeof value === 'number') return Number.isInteger(value) ? 's.int()' : 's.number()';
  if (typeof value === 'boolean') return 's.boolean()';
  if (value && typeof value === 'object') return 's.object({ /* its fields */ })';
  return 's.string()';
}

/**
 * `{ a: s.string() }` for the fields the handler read. The other fields of the request are counted, not named: who
 * sent the request chose them (a page in another tab can send one to localhost), and a schema copied from this line
 * would accept them.
 */
function shape(raw, read, text) {
  const source = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  // printable ASCII names only (no line separators or bidi controls that could forge a log line), at most 64 long
  const names = [...new Set(read)].filter((k) => PRINTABLE.test(k)).slice(0, MAX_FIELDS);
  const others = Object.keys(source).filter((k) => k !== '_csrf' && !names.includes(k)).length;
  const shown = names.map((k) => `${IDENTIFIER.test(k) ? k : quote(k)}: ${schemaFor(Object.hasOwn(source, k) ? source[k] : undefined, text)}`);
  const note = others ? `/* the request sent ${others} other field${others === 1 ? '' : 's'}: add one when the handler reads it */` : '';
  return `{ ${[...shown, note].filter(Boolean).join(', ')} }`;
}

function message({ kind, field, route, raw, text }) {
  const where = `${route.method} ${route.pattern}`;
  const read = `ctx.${kind}${IDENTIFIER.test(field) ? `.${field}` : `[${quote(field)}]`}`;
  const call = (option, fields) => `app.route('${route.method}', '${route.pattern}', { ${option}: ${fields} }, handler)`;
  if (kind === 'body' && (route.method === 'GET' || route.method === 'HEAD')) {
    return withHint(
      `[lootless] ${where}: ${read} is undefined: a ${route.method} request has no body`,
      `read it from the query string: ${call('query', shape(undefined, [field], true))}, then ctx.query${read.slice('ctx.body'.length)}`,
      SEE.schemas,
    );
  }
  return withHint(
    `[lootless] ${where}: ${read} is undefined: the route has no ${kind} schema, and ctx.${kind} holds only input that passed one`,
    `${call(kind, shape(raw, [field], text))}${FIX_LINE}or read ctx.unsafe.${kind === 'body' ? 'rawBody' : 'rawQuery'}, unvalidated`,
    SEE.schemas,
  );
}

/**
 * ctx.query or ctx.body for a route without that schema, in development: an empty object that warns, once per route
 * and kind, when the handler reads a field it does not have. Writes and own fields behave as on a plain object.
 */
export function unvalidated({ kind, route, raw, text, warn, warned }) {
  const target = {};
  const check = (key) => {
    if (typeof key !== 'string' || Object.hasOwn(target, key) || key in Object.prototype || NOT_FIELDS.has(key)) return;
    if (warned.has(kind)) return;
    warned.add(kind);
    warn(message({ kind, field: key, route, raw, text }));
  };
  return new Proxy(target, {
    get(t, key, receiver) {
      check(key);
      return Reflect.get(t, key, receiver);
    },
    has(t, key) {
      check(key);
      return Reflect.has(t, key);
    },
  });
}
