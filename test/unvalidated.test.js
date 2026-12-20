// ctx.query and ctx.body hold only validated input, so without a schema they are empty. In development, reading a field
// of one says so, once per route, with the schema to add (src/unvalidated.js); production keeps plain empty objects.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { types } from 'node:util';
import { s } from '../src/index.js';
import { schemaFor } from '../src/unvalidated.js';
import { SEE } from '../src/hints.js';
import { start } from './helpers.js';
// loaded up front: listen() locks the process down
import '../src/isolation/index.js';

function logged() {
  const lines = [];
  return { lines, logger: { warn: (l) => lines.push(l), info() {}, error() {} } };
}
const warnings = (lines) => lines.filter((l) => /: ctx\.(body|query)/.test(l));

test('[unvalidated] development: a body field read without a schema names the schema to add, from what arrived', async () => {
  const { lines, logger } = logged();
  const srv = await start((app) => {
    app.route('POST', '/notes', { public: true, csrf: false }, (ctx) => ({ title: ctx.body.title ?? null }));
  }, { env: 'development', logger });
  try {
    const r = await srv.request('POST', '/notes', { body: { title: 'a', done: true, tags: ['x'], n: 1.5, meta: { k: 1 }, _csrf: 't' } });
    assert.deepEqual(r.json, { title: null }, 'the value is still undefined: validated input only');
    await srv.request('POST', '/notes', { body: { title: 'b' } });
    const w = warnings(lines);
    assert.equal(w.length, 1, 'once per route');
    assert.equal(w[0], [
      '[lootless] POST /notes: ctx.body.title is undefined: the route has no body schema, and ctx.body holds only input that passed one',
      // the fields the handler read, not the others the request sent (a page in another tab can send any to localhost)
      "  fix: app.route('POST', '/notes', { body: { title: s.string(), /* the request sent 4 other fields: add one when the handler reads it */ } }, handler)",
      '       or read ctx.unsafe.rawBody, unvalidated',
      `  see: ${SEE.schemas}`,
    ].join('\n'));
  } finally {
    await srv.close();
  }
});

test('[unvalidated] query strings are text: numbers and booleans are suggested as the coerced schemas', async () => {
  const { lines, logger } = logged();
  const srv = await start((app) => {
    app.route('GET', '/search', { public: true }, (ctx) => ({ q: ctx.query.q ?? null }));
    app.route('GET', '/body', { public: true }, (ctx) => ({ t: ctx.body.title ?? null }));
  }, { env: 'development', logger });
  try {
    await srv.request('GET', '/search?q=hi&page=2&debug=true&a-b=1');
    await srv.request('GET', '/body');
    const [query, body] = warnings(lines);
    assert.match(query, /^\[lootless\] GET \/search: ctx\.query\.q is undefined: the route has no query schema/);
    assert.match(query, /fix: app\.route\('GET', '\/search', \{ query: \{ q: s\.string\(\), \/\* the request sent 3 other fields: add one when the handler reads it \*\/ \} \}, handler\)/);
    assert.match(query, /or read ctx\.unsafe\.rawQuery, unvalidated/);
    // a GET has no body: the query string is where its input is
    assert.equal(body.split('\n')[0], '[lootless] GET /body: ctx.body.title is undefined: a GET request has no body');
    assert.match(body, /fix: read it from the query string: app\.route\('GET', '\/body', \{ query: \{ title: s\.string\(\) \} \}, handler\), then ctx\.query\.title/);
  } finally {
    await srv.close();
  }
});

test('[unvalidated] what is not the handler asking for a field stays quiet: JSON, await, spread, own fields, routes with schemas', async () => {
  const { lines, logger } = logged();
  const srv = await start((app) => {
    app.route('POST', '/quiet', { public: true, csrf: false }, async (ctx) => {
      const awaited = await ctx.body; // then
      ctx.query.page = 1; // a field the handler set itself
      return { json: JSON.stringify(ctx.body), keys: Object.keys(ctx.query), spread: { ...ctx.body }, own: ctx.query.page, str: String(ctx.body), awaited: typeof awaited, has: Object.hasOwn(ctx.body, 'x') };
    });
    app.route('POST', '/schema', { public: true, csrf: false, body: { title: s.string() }, query: { q: s.string().optional() } }, (ctx) => ({ title: ctx.body.title, missing: ctx.body.other ?? null, q: ctx.query.q ?? null }));
  }, { env: 'development', logger });
  try {
    const quiet = await srv.request('POST', '/quiet', { body: { x: 1 } });
    assert.deepEqual(quiet.json, { json: '{}', keys: ['page'], spread: {}, own: 1, str: '[object Object]', awaited: 'object', has: false });
    const schema = await srv.request('POST', '/schema', { body: { title: 't' } });
    assert.deepEqual(schema.json, { title: 't', missing: null, q: null });
    assert.deepEqual(warnings(lines), []);
  } finally {
    await srv.close();
  }
});

test('[unvalidated] production and test: plain empty objects, no warning', async () => {
  for (const env of ['production', 'test']) {
    const { lines, logger } = logged();
    const srv = await start((app) => {
      app.route('POST', '/notes', { public: true, csrf: false }, (ctx) => ({ title: ctx.body.title ?? null, plain: Object.getPrototypeOf(ctx.body) === Object.prototype && !types.isProxy(ctx.body) }));
    }, { env, logger, egress: false, lockdown: false });
    try {
      const r = await srv.request('POST', '/notes', { body: { title: 'a' } });
      assert.deepEqual(r.json, { title: null, plain: true }, env);
      assert.deepEqual(warnings(lines), [], env);
    } finally {
      await srv.close();
    }
  }
});

test('[unvalidated] schemaFor: JSON keeps its types, text is coerced', () => {
  assert.equal(schemaFor('2', true), 's.int()');
  assert.equal(schemaFor('2', false), 's.string()');
  assert.equal(schemaFor('false', true), 's.boolean()');
  assert.equal(schemaFor('12345678901234567890', true), 's.string()', 'too long for a safe integer');
  assert.equal(schemaFor(2.5, false), 's.number()');
  assert.equal(schemaFor([], false), 's.array(s.string())');
  assert.equal(schemaFor({ a: { b: 1 } }, false), 's.object({ /* its fields */ })');
  assert.equal(schemaFor(null, false), 's.string()');
  // release-candidate audit: nested arrays are described one level deep (a deep one made a long log line)
  assert.equal(schemaFor([[[[1]]]], false), 's.array(s.array(s.string()))');
});

test('[unvalidated] release-candidate audit: a field name that is not printable ASCII is not written to the log', async () => {
  const { lines, logger } = logged();
  const srv = await start((app) => {
    app.route('POST', '/x', { public: true, csrf: false }, (ctx) => ({ v: ctx.body['x\u2028[lootless] FAKE\u202e'] ?? null }));
  }, { env: 'development', logger });
  try {
    await srv.request('POST', '/x', { body: { 'x\u2028[lootless] FAKE\u202e': 1 } });
    const [w] = warnings(lines);
    assert.ok(w && !/[\u2028\u2029\u202e]/.test(w), w);
  } finally {
    await srv.close();
  }
});
