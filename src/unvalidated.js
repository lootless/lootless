// ctx.query and ctx.body hold only input that passed the route's schema: without one they are empty, and a handler that
// reads ctx.body.title gets undefined with no word why. In development they warn instead, once per route, with the
// schema to add, guessed from the request that came in. Production keeps plain empty objects (src/app.js decides).
import { withHint, SEE, FIX_LINE } from './hints.js';

const IDENTIFIER = /^[A-Za-z_$][\w$]*$/;
const MAX_FIELDS = 8;
// read by JSON.stringify, await, and test runners: not the handler asking for a field
const NOT_FIELDS = new Set(['then', 'toJSON', 'asymmetricMatch', '$$typeof', 'nodeType']);

/**
 * A schema, as source text, for a value as it arrived. Query strings and forms are text and validated with coercion,
 * so '2' suggests s.int() and 'true' s.boolean(); JSON keeps its types.
 */
export function schemaFor(value, text, depth = 0) {
  if (Array.isArray(value)) return `s.array(${value.length ? schemaFor(value[0], text, depth + 1) : 's.string()'})`;
  if (typeof value === 'string') {
    if (text && /^-?\d{1,15}$/.test(value)) return 's.int()';
    if (text && (value === 'true' || value === 'false')) return 's.boolean()';
    return 's.string()';
  }
  if (typeof value === 'number') return Number.isInteger(value) ? 's.int()' : 's.number()';
  if (typeof value === 'boolean') return 's.boolean()';
  if (value && typeof value === 'object') return depth < 1 ? `s.object(${shape(value, [], text, depth + 1)})` : 's.object({ ... })';
  return 's.string()';
}

/** `{ a: s.string(), ... }` for the fields read first, then the others that arrived, at most MAX_FIELDS. */
function shape(raw, read, text, depth = 0) {
  const source = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  // names come from the request: a long one is left out of the log line (others are quoted, so a newline stays escaped)
  const names = [...new Set([...read, ...Object.keys(source).filter((k) => k !== '_csrf' && k.length <= 64)])];
  if (!names.length) return '{}';
  const shown = names.slice(0, MAX_FIELDS).map((k) => `${IDENTIFIER.test(k) ? k : JSON.stringify(k)}: ${schemaFor(Object.hasOwn(source, k) ? source[k] : undefined, text, depth)}`);
  const more = names.length - shown.length;
  return `{ ${shown.join(', ')}${more ? `, /* ${more} more */` : ''} }`;
}

function message({ kind, field, route, raw, text }) {
  const where = `${route.method} ${route.pattern}`;
  const read = `ctx.${kind}${IDENTIFIER.test(field) ? `.${field}` : `[${JSON.stringify(field)}]`}`;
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
