// Shield's route schemas: what a request to each declared route of the app may hold. Shield only refuses: the request
// goes on byte for byte, so what was checked must be what the app reads, and every framework reads a little
// differently. Guessing each one's reading does not end (an audit found twelve that a first version had missed), so on
// declared routes a request comes in one plain form, or not at all:
// - the path as declared. Another spelling that some framework routes to a declared path (/API/users, /users/,
//   /%75sers, /users.json, /index.php/users, /login.php/x) is refused, not interpreted
// - a declared path takes its declared methods only, and no _method parameter (Rails, Laravel, method-override)
// - parameters that are not declared pass only in a query, only with a plain name ([page], filter.page, and !page are
//   read as "page" somewhere), and only on routes without a declared body: PHP, Laravel, Rails, Go, and Flask merge the
//   query into the body's fields
// - JSON: no key twice in an object, at any depth; valid UTF-8. Forms: no ";", no broken percent-encoding, and not JSON
// - values are checked as sent, not trimmed first
import { Schema, ValidationError, foldName, s, toSchema, validate } from './validate.js';

const ROUTE_KEYS = new Set(['params', 'query', 'body']);
const METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const JSON_BODY = /^application\/(json|[a-z0-9.!#$&^_-]+\+json)$/i;
const FORM_BODY = /^application\/x-www-form-urlencoded$/i;
/**
 * Whether some framework reads a body of this type as fields: a form or JSON, however the type is written (Rack and PHP
 * cut it at a comma or a space, Laravel looks for "/json" anywhere in it), plain text, or no type at all. Not multipart,
 * and not a file's own type (image/png).
 */
const mayBeFields = (type) => type.trim() === '' || (!/^multipart\//i.test(type.trim()) && /json|form-urlencoded|^\s*text\/plain/i.test(type)) || !/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+[ \t]*(;|$)/i.test(type.trim());
const UTF8 = /^\s*(?:charset\s*=\s*"?(?:utf-?8|us-ascii)"?\s*)?$/i;

// ── Schemas written as JSON (shield.json): { "type": "string", "max": 100, "optional": true } ──

const JSON_TYPES = {
  string: ['min', 'max', 'pattern'],
  int: ['min', 'max'],
  number: ['min', 'max'],
  boolean: [],
  email: [],
  uuid: [],
  enum: ['values'],
  array: ['items', 'min', 'max'],
  object: ['fields', 'unknown'],
};

function pick(o, keys) {
  return Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));
}

/** A schema: one of s.*, its JSON form, or a map of field names to either. */
function schemaOf(x, where) {
  if (x instanceof Schema) return x;
  if (x === null || typeof x !== 'object' || Array.isArray(x)) throw new TypeError(`[lootless] ${where}: expected a schema (s.*, { "type": ... }, or an object of them)`);
  if (typeof x.type !== 'string') {
    return s.object(Object.fromEntries(Object.entries(x).map(([k, v]) => [k, schemaOf(v, `${where}.${k}`)])));
  }
  const known = Object.hasOwn(JSON_TYPES, x.type) ? JSON_TYPES[x.type] : null;
  if (!known) throw new TypeError(`[lootless] ${where}: unknown type ${JSON.stringify(x.type)} (one of ${Object.keys(JSON_TYPES).join(', ')})`);
  for (const k of Object.keys(x)) if (k !== 'type' && k !== 'optional' && !known.includes(k)) throw new Error(`[lootless] ${where}: unknown option "${k}" for type "${x.type}"`);
  if (x.optional !== undefined && typeof x.optional !== 'boolean') throw new TypeError(`[lootless] ${where}: optional must be true or false`);
  let schema;
  if (x.type === 'string') {
    const o = pick(x, ['min', 'max']);
    if (x.pattern !== undefined) {
      if (typeof x.pattern !== 'string') throw new TypeError(`[lootless] ${where}: pattern must be a string`);
      // the whole value, always: a pattern without ^ and $ would accept anything around a match
      o.pattern = new RegExp(`^(?:${x.pattern})$`, 'u');
    }
    schema = s.string(o);
  } else if (x.type === 'enum') schema = s.enum(x.values);
  else if (x.type === 'array') schema = s.array(schemaOf(x.items, `${where}[]`), pick(x, ['min', 'max']));
  else if (x.type === 'object') {
    if (x.fields === null || typeof x.fields !== 'object') throw new TypeError(`[lootless] ${where}: an object needs "fields"`);
    schema = s.object(Object.fromEntries(Object.entries(x.fields).map(([k, v]) => [k, schemaOf(v, `${where}.${k}`)])), pick(x, ['unknown']));
  } else schema = s[x.type](pick(x, known));
  return x.optional ? schema.optional() : schema;
}

// ── Paths ──

const LITERAL = /^[\p{L}\p{N}\p{M}._~@,=-]+$/u; // no pattern syntax of some framework: {id}, <int:id>, [id], *path, (x)
const SCRIPT = /\.(php\d?|phtml|cgi|fcgi|py|pl|rb|aspx?|ashx|jspx?|do|cfm)$/i;
const foldCase = (x) => x.toUpperCase().toLowerCase(); // as Unicode folding does: \u017f is "s", \u212a is "k"

/** { parts, slash }: a declared path. */
function compilePath(pattern, where) {
  const parts = pattern.split('/').slice(1);
  const slash = parts[parts.length - 1] === '';
  if (slash) parts.pop();
  const names = new Set();
  return {
    slash,
    parts: parts.map((p, i) => {
      if (p === '*') {
        if (i !== parts.length - 1) throw new Error(`[lootless] ${where}: "*" must be the last segment`);
        return { rest: true };
      }
      if (!p.startsWith(':')) {
        if (!LITERAL.test(p)) throw new Error(`[lootless] ${where}: bad path segment ${JSON.stringify(p)}: a path is written as /api/users/:id or /files/* (decoded, without a query)`);
        return { literal: p, folded: foldCase(p) };
      }
      const name = p.slice(1);
      if (!/^\w+$/.test(name) || names.has(name)) throw new Error(`[lootless] ${where}: bad or repeated parameter name ${JSON.stringify(p)}`);
      names.add(name);
      return { name };
    }),
  };
}

/** A request's path: its segments as sent, whether it ends in "/", and the readings some framework may have of it. */
function readPath(rawPath) {
  const raw = rawPath.split('/').slice(1);
  const slash = raw[raw.length - 1] === '';
  if (slash) raw.pop();
  // decoded until nothing is left to decode, without matrix parameters or case
  const loose = raw.map((p) => {
    let x = p;
    for (let i = 0; i < 4 && x.includes('%'); i++) {
      try {
        x = decodeURIComponent(x);
      } catch {
        break;
      }
    }
    return foldCase(x.split(';')[0].trim());
  });
  // a front controller in the path: /index.php/users is /users to Laravel and others
  const readings = [loose];
  for (let i = 0; i < loose.length - 1 && i < 4; i++) if (SCRIPT.test(loose[i])) readings.push(loose.slice(i + 1));
  // and its index: /index.php is /, /users/index.html is /users
  if (/^(index|default)\.[a-z0-9]+$/.test(loose[loose.length - 1] ?? '')) readings.push(loose.slice(0, -1));
  return { raw, slash, readings };
}

/** Whether a segment is this literal as a client writes it: itself, or with only what is not ASCII encoded. */
function isLiteral(segment, literal) {
  if (segment === literal) return true;
  if (!segment.includes('%')) return false;
  return segment.replace(/%[0-9a-f]{2}/gi, (x) => x.toUpperCase()) === encodeURI(literal);
}

/** { params } when the request's path is this one as declared, else null. */
function matchExact({ parts, slash }, path) {
  const params = {};
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (p.rest) return i < path.raw.length ? { params } : null;
    if (i >= path.raw.length) return null;
    if (p.name !== undefined) params[p.name] = decodeURIComponent(path.raw[i]);
    else if (!isLiteral(path.raw[i], p.literal)) return null;
  }
  return path.raw.length === parts.length && (path.slash === slash || parts.length === 0) ? { params } : null;
}

/** Whether some framework may route the request's path to this declared one. Generous: it only refuses. */
function matchLoose({ parts }, path) {
  return path.readings.some((segments) => {
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      // "/files/" is /files/* and /files/:name with an empty name to some
      if (p.rest) return i < segments.length || path.slash;
      if (i >= segments.length) return p.name !== undefined && path.slash && i === segments.length && i === parts.length - 1;
      if (p.name !== undefined) continue;
      const last = i === parts.length - 1;
      const suffixed = last && i === segments.length - 1 && segments[i].startsWith(`${p.folded}.`); // a format: /users.json
      if (segments[i] !== p.folded && !suffixed) return false;
      if (last && SCRIPT.test(p.folded) && segments.length > parts.length) return true; // /login.php/x runs /login.php
    }
    return segments.length === parts.length;
  });
}

/** The more specific of two paths first: at the first segment that differs, a literal, then a parameter, then "*". */
function bySpecificity(a, b) {
  const rank = (p) => (p === undefined ? 3 : p.literal !== undefined ? 0 : p.rest ? 2 : 1);
  for (let i = 0; i < Math.max(a.path.parts.length, b.path.parts.length); i++) {
    const d = rank(a.path.parts[i]) - rank(b.path.parts[i]);
    if (d) return d;
  }
  return 0;
}

// ── Reading a request's parameters and body ──

const refuse = (path, message) => {
  throw new ValidationError([{ path, message }]);
};

/** The parameters of a query or a form, repeated ones as arrays (a schema that is not an array refuses them). */
function parametersOf(text, where, maxParams) {
  try {
    decodeURIComponent(text); // broken escapes and bytes that are not UTF-8: replaced by some parsers, kept by others
  } catch {
    refuse(where, 'malformed percent-encoding');
  }
  if (text.includes(';')) refuse(where, '";" separates parameters in some parsers: send it as %3B');
  // qs (Express) splits a parameter at "]=" when there is one, not at its first "=": name=x[]=1 is "name=x[]" to it
  for (const part of text.split('&')) {
    const bracket = part.indexOf(']=');
    if (bracket !== -1 && part.indexOf('=') < bracket) refuse(where, '"]=" in a value: send it as %5D%3D');
  }
  const out = new Map();
  let n = 0;
  for (const [k, v] of new URLSearchParams(`&${text}`)) { // & first: it would drop a leading "?", which others keep in the name
    if (++n > maxParams) refuse(where, 'too many parameters');
    if (out.has(k)) out.get(k).push(v);
    else out.set(k, [v]);
  }
  const plain = Object.create(null);
  for (const [k, vs] of out) plain[k] = vs.length === 1 ? vs[0] : vs;
  return plain;
}

const PLAIN_NAME = /^[A-Za-z0-9_-]{1,100}$/;
/** _method, as Rails and Laravel read it: "[_method]" to Rack, ".method" to PHP. Not a field of the app's named "method". */
const changesMethod = (name) => name.trim().toLowerCase().replace(/[[\]]/g, '').replace(/[ .]/g, '_') === '_method';

/** What undeclared names are compared with: declared names, and what is left of them without brackets and dots. */
function namesOf(fields) {
  return new Set([...fields].flatMap((name) => [foldName(name), foldName(name.replace(/[[\].]/g, '')), foldName(name.split(/[[.]/)[0])]));
}

/** Refuse the undeclared names of a query or form that some parser may read as something the route declares. */
function checkNames(parameters, declared, taken, where) {
  for (const name of Object.keys(parameters)) {
    if (declared?.has(name)) continue; // the schema checks it
    const said = name.slice(0, 50);
    if (!PLAIN_NAME.test(name)) refuse(where, `undeclared parameter ${JSON.stringify(said)}: not a plain name`);
    if (changesMethod(name)) refuse(said, 'may change the method');
    if (taken.has(foldName(name))) refuse(said, 'reads like a declared parameter');
  }
}

/** Whether a JSON text (valid: parsed before) has an object with the same key twice. Linear, without recursion. */
export function repeatedKey(text) {
  const stack = []; // a Set of keys for an object, null for an array
  let key = false; // the next string is a key
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x22) {
      const start = i;
      for (i++; text.charCodeAt(i) !== 0x22; i++) if (text.charCodeAt(i) === 0x5c) i++;
      if (!key) continue;
      key = false;
      const raw = text.slice(start, i + 1);
      const name = raw.includes('\\') ? JSON.parse(raw) : raw.slice(1, -1);
      const keys = stack[stack.length - 1];
      if (keys.has(name)) return name;
      keys.add(name);
    } else if (c === 0x7b) {
      stack.push(new Set());
      key = true;
    } else if (c === 0x5b) {
      stack.push(null);
      key = false;
    } else if (c === 0x7d || c === 0x5d) {
      stack.pop();
      key = false;
    } else if (c === 0x2c) key = stack[stack.length - 1] !== null;
  }
  return null;
}

const utf8 = new TextDecoder('utf-8', { fatal: true }); // drops a byte-order mark, as parsers that accept one do
const utf8WithMark = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }); // in a form it is part of the first name

/** Prefix the paths of a ValidationError ("name" → "body.name"). */
function within(where, f) {
  try {
    return f();
  } catch (e) {
    if (!(e instanceof ValidationError)) throw e;
    throw new ValidationError(e.issues.map(({ path, message }) => ({ path: path === where || path.startsWith(`${where}:`) ? path : path === '(root)' ? where : `${where}.${path}`, message })));
  }
}

export class ShieldRoutes {
  #routes = [];
  /** routes: { 'POST /api/users/:id': { params, query, body } } */
  constructor(routes, { maxParams = 256 } = {}) {
    if (routes === null || typeof routes !== 'object' || Array.isArray(routes)) throw new TypeError("[lootless] shield.routes must be an object such as { 'POST /api/users': { body: { name: s.string() } } }");
    this.maxParams = maxParams;
    const seen = new Set();
    for (const [name, options] of Object.entries(routes)) {
      const where = `shield.routes[${JSON.stringify(name)}]`;
      const m = /^([A-Z]+) (\/\S*)$/.exec(name);
      if (!m || !METHODS.has(m[1])) throw new Error(`[lootless] ${where}: expected a method and a path, such as "POST /api/users/:id" (methods: ${[...METHODS].join(', ')}; HEAD goes with GET)`);
      if (options === null || typeof options !== 'object' || Array.isArray(options)) throw new TypeError(`[lootless] ${where} must be an object with params, query, and body`);
      for (const k of Object.keys(options)) if (!ROUTE_KEYS.has(k)) throw new Error(`[lootless] ${where}: unknown option "${k}" (params, query, body)`);
      const path = compilePath(m[2], where);
      const same = `${m[1]} ${path.parts.map((p) => p.folded ?? (p.rest ? '*' : ':')).join('/')}`;
      if (seen.has(same)) throw new Error(`[lootless] ${where} is declared twice (without case or a last slash)`);
      seen.add(same);
      const route = { name, method: m[1], path, params: null, query: null, taken: new Set(), body: null, bodyTaken: new Set(), anyBody: options.body === 'any' };
      const pathNames = path.parts.filter((p) => p.name !== undefined).map((p) => p.name);
      if (options.params !== undefined) {
        if (options.params === null || typeof options.params !== 'object' || options.params instanceof Schema) throw new TypeError(`[lootless] ${where}.params must be an object of the path's parameters`);
        for (const k of Object.keys(options.params)) if (!pathNames.includes(k)) throw new Error(`[lootless] ${where}.params: the path has no :${k}`);
        route.params = s.object(Object.fromEntries(Object.entries(options.params).map(([k, v]) => [k, schemaOf(v, `${where}.params.${k}`)])), { unknown: 'strip' });
      }
      if (options.query !== undefined) {
        if (options.query === null || typeof options.query !== 'object' || options.query instanceof Schema) throw new TypeError(`[lootless] ${where}.query must be an object of parameters`);
        route.query = Object.fromEntries(Object.entries(options.query).map(([k, v]) => [k, schemaOf(v, `${where}.query.${k}`)]));
        route.query = s.object(route.query, { unknown: 'strip' });
      }
      route.taken = namesOf([...pathNames, ...(route.query?.fields ?? [])]);
      if (options.body !== undefined && !route.anyBody) {
        route.body = toSchema(schemaOf(options.body, `${where}.body`));
        if (route.body.fields) route.bodyTaken = namesOf(route.body.fields);
      }
      this.#routes.push(route);
    }
    this.#routes.sort(bySpecificity);
  }

  /**
   * What is declared for a request: { route, params } (for OPTIONS { preflight: [those] }), { methods } when the path is
   * declared for other methods only, { spelling: route } when it is another spelling of a declared path, or null.
   */
  match(method, url) {
    const q = url.indexOf('?');
    const path = readPath(q === -1 ? url : url.slice(0, q));
    const wanted = method === 'HEAD' ? 'GET' : method;
    const exact = [];
    for (const route of this.#routes) {
      const m = matchExact(route.path, path);
      if (m) exact.push({ route, params: m.params });
      else if (matchLoose(route.path, path)) return { spelling: route };
    }
    if (!exact.length) return null;
    if (method === 'OPTIONS') return { preflight: exact };
    return exact.find(({ route }) => route.method === wanted) ?? { methods: exact.map(({ route }) => route.method) };
  }

  /** Throws a ValidationError unless the path parameters and the query are as declared. */
  checkTarget({ route, params }, url) {
    if (route.params) within('params', () => validate(route.params, params, { coerce: true, asSent: true }));
    const q = url.indexOf('?');
    within('query', () => {
      const query = q === -1 ? {} : parametersOf(url.slice(q + 1), 'query', this.maxParams);
      const declared = route.query?.fields;
      if (route.body) {
        for (const name of Object.keys(query)) if (!declared?.has(name)) refuse(name.slice(0, 50), 'undeclared (on a route with a body, frameworks read the query as fields of it)');
      }
      checkNames(query, declared, route.taken, 'query');
      if (route.query) validate(route.query, query, { coerce: true, asSent: true });
    });
  }

  /** A CORS preflight, or an OPTIONS an app's handler may take for its own: no body, and what a declared method may ask. */
  checkPreflight(routes, url, hasBody) {
    if (hasBody) refuse('body', 'OPTIONS takes none');
    let refused;
    for (const found of routes) {
      try {
        return this.checkTarget(found, url);
      } catch (e) {
        refused ??= e;
      }
    }
    throw refused;
  }

  /** Whether the route's body has to be read; throws when it may have none, or not of this type. */
  needsBody({ route }, { hasBody, type, encoding }) {
    if (route.anyBody) return hasBody && encoding === 'identity' && mayBeFields(type); // for _method
    if (!route.body) {
      if (hasBody) refuse('body', 'the route takes none (declare body, or body: "any")');
      return false;
    }
    if (!hasBody) return true;
    if (encoding !== 'identity') refuse('body', 'compressed');
    const [media, ...parameters] = type.split(';');
    if (!JSON_BODY.test(media.trim()) && !FORM_BODY.test(media.trim())) refuse('body', 'not JSON or a form (Content-Type)');
    if (parameters.length > 1 || !parameters.every((p) => UTF8.test(p))) refuse('body', 'Content-Type parameters other than charset=utf-8');
    return true;
  }

  /** Throws a ValidationError unless the body is as declared. body: a Buffer, or null for none. */
  checkBody({ route }, body, type) {
    within('body', () => {
      if (route.anyBody) {
        // whichever way the app reads it
        const text = body?.toString('utf8') ?? '';
        let json = null;
        try {
          json = JSON.parse(text.replace(/^\ufeff/, ''));
        } catch {}
        if (json !== null && typeof json === 'object') {
          if (Object.hasOwn(json, '_method')) refuse('_method', 'may change the method');
          if (JSON_BODY.test(type.split(';')[0].trim())) return; // said plainly: not read as a form, which it could be as well
        }
        for (const name of new URLSearchParams(text.replaceAll(';', '&')).keys()) if (changesMethod(name.trim())) refuse(name.slice(0, 50), 'may change the method');
        return;
      }
      let value = {};
      let coerce = false;
      if (body?.length) {
        const form = FORM_BODY.test(type.split(';')[0].trim());
        let text;
        try {
          text = (form ? utf8WithMark : utf8).decode(body);
        } catch {
          refuse('body', 'not valid UTF-8');
        }
        if (form) {
          // an app that does not look at the Content-Type would read it as JSON
          if (/^\s*[[{"]/.test(text)) refuse('body', 'JSON sent as a form');
          value = parametersOf(text, 'body', this.maxParams);
          coerce = true;
          checkNames(value, route.body.fields, route.bodyTaken, 'body');
        } else {
          try {
            value = JSON.parse(text);
          } catch {
            refuse('body', 'malformed JSON');
          }
          const twice = repeatedKey(text);
          if (twice !== null) refuse(twice.slice(0, 50), 'the same key twice');
          if (value !== null && typeof value === 'object' && Object.hasOwn(value, '_method') && !route.body.fields?.has('_method')) refuse('_method', 'may change the method');
        }
      }
      validate(route.body, value, { coerce, asSent: true });
    });
  }
}
