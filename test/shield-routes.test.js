// Shield's route schemas (src/shield-routes.js): declared routes take declared requests only, however the request is
// spelled, and what passes reaches the app byte for byte.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createShield, s } from '../src/shield.js';
import { ShieldRoutes, repeatedKey } from '../src/shield-routes.js';

let up;
const seen = [];
const closers = [];
before(async () => {
  up = http.createServer((q, r) => {
    const chunks = [];
    q.on('data', (c) => chunks.push(c)).on('end', () => {
      seen.push({ method: q.method, url: q.url, type: q.headers['content-type'], body: Buffer.concat(chunks) });
      r.end('ok');
    });
  });
  await new Promise((r) => up.listen(0, '127.0.0.1', r));
});
after(async () => {
  for (const c of closers) await c();
  await new Promise((r) => up.close(r));
});

async function shield(options) {
  const events = [];
  const server = await createShield({ upstream: `http://127.0.0.1:${up.address().port}`, env: 'test', rateLimit: false, onEvent: (e) => events.push(e), ...options }).listen(0, '127.0.0.1');
  closers.push(() => new Promise((r) => server.close(r)));
  /** The status, and whether the app saw the request exactly as sent. */
  const send = (method, url, { type, body, headers = {} } = {}) => new Promise((resolve, reject) => {
    seen.length = 0;
    const payload = body === undefined ? undefined : Buffer.isBuffer(body) ? body : Buffer.from(body);
    const h = { host: 'localhost', ...headers };
    if (payload) Object.assign(h, { 'content-type': type ?? 'application/json', 'content-length': payload.length });
    const q = http.request({ host: '127.0.0.1', port: server.address().port, method, path: url, headers: h, agent: false }, (res) => {
      res.resume();
      res.on('end', () => {
        if (res.statusCode === 200) {
          assert.equal(seen.length, 1);
          assert.equal(seen[0].url, url);
          assert.ok(seen[0].body.equals(payload ?? Buffer.alloc(0)), 'the body goes on byte for byte');
        } else assert.equal(seen.length, 0, 'refused: the app sees nothing');
        resolve(res.statusCode);
      });
    });
    q.on('error', reject);
    q.end(payload);
  });
  return { send, events };
}

const ROUTES = {
  'GET /api/users': { query: { page: s.int({ min: 1, max: 100 }).optional(), role: s.enum(['user', 'editor']).optional() } },
  'POST /api/users': { body: { name: s.string({ max: 20 }), age: s.int({ min: 0, max: 150 }).optional(), address: s.object({ city: s.string() }).optional() } },
  'GET /api/users/:id': { params: { id: s.int({ min: 1 }) } },
  'GET /api/users/me': {},
  'DELETE /api/users/:id': { params: { id: s.int({ min: 1 }) } },
  'POST /upload': { body: 'any' },
  'PATCH /loose': { body: s.object({ name: s.string() }, { unknown: 'strip' }) },
};
const FORM = 'application/x-www-form-urlencoded';

describe('[shield] route schemas', () => {
  test('declared requests pass, others are refused with what is wrong, and never the value', async () => {
    const { send, events } = await shield({ routes: ROUTES });
    for (const [method, url, o] of [
      ['GET', '/api/users'], ['GET', '/api/users?page=2&role=editor'], ['HEAD', '/api/users?page=2'], ['GET', '/api/users?utm_source=x&fbclid=y'], ['OPTIONS', '/api/users'],
      ['GET', '/api/users/5'], ['GET', '/api/users/me'], ['DELETE', '/api/users/5'],
      ['POST', '/api/users', { body: '{ "name" : "Kim\\u0021", "age": 30, "address": {"city":"Seoul"} }' }],
      ['POST', '/api/users', { body: '{"name":"김"}', type: 'application/json; charset=UTF-8' }],
      ['POST', '/api/users', { body: 'name=a+b&age=3', type: FORM }],
      ['POST', '/upload', { body: 'anything', type: 'multipart/form-data; boundary=x' }],
      ['PATCH', '/loose', { body: '{"name":"a","other":{"deep":1}}' }],
      ['POST', '/not/declared', { body: '{"isAdmin":true}' }],
    ]) assert.equal(await send(method, url, o), 200, `${method} ${url}`);
    assert.deepEqual(events, []);

    assert.equal(await send('POST', '/api/users', { body: '{"name":"secret-name","isAdmin":true,"age":"1"}' }), 400);
    assert.equal(events.length, 1);
    assert.equal(events[0].type, 'schema_rejected');
    assert.equal(events[0].detail, 'POST /api/users: body.age: expected number; body.isAdmin: unknown field');
  });

  test('the same route by another spelling is the same route', async () => {
    const { send } = await shield({ routes: ROUTES, paths: { allowSemicolon: true } });
    const bad = { body: '{"name":"a","isAdmin":true}' };
    for (const url of ['/api/users', '/API/Users', '/api/users/', '/%61pi/%55sers', '/api/users.json', '/api/users;v=1', '/api;x/users', '/api/users?x=1']) assert.equal(await send('POST', url, bad), 400, url);
    for (const url of ['/api/users#', '/api/users#/5', '/api#/users', '/api/users?page=1#x']) assert.equal(await send('POST', url, bad), 400, url);
    for (const url of ['/api/users/abc', '/api/users/0', '/api/users/5;x', '/api/users/1e3', '/api/users/%35%20', '/Api/Users/-1']) assert.equal(await send('GET', url), 400, url);
  });

  test('a declared path takes its declared methods, and nothing that changes the method', async () => {
    const { send, events } = await shield({ routes: ROUTES });
    for (const method of ['PUT', 'PATCH', 'DELETE']) assert.equal(await send(method, '/api/users'), 405, method);
    assert.equal(events.at(-1).type, 'undeclared_route');
    for (const q of ['_method=DELETE', '_METHOD=put', '%5Fmethod=DELETE', '_method[]=DELETE', '+_method=DELETE']) assert.equal(await send('GET', `/api/users/5?${q}`), 400, q);
    assert.equal(await send('POST', '/api/users', { body: 'name=a&_method=DELETE', type: FORM }), 400);
    assert.equal(await send('PATCH', '/loose', { body: 'name=a&_method=DELETE', type: FORM }), 400);
  });

  test('query and form parameters: one reading only', async () => {
    const { send } = await shield({ routes: ROUTES });
    for (const q of ['page=0', 'page=1&page=2', 'page[]=1', 'page[$gt]=1', 'page.x=1', 'PAGE=9999', '%20page=9999', 'page%00=1', 'page%20=9', 'role=admin', 'role=user%20', 'page=1;role=admin', 'page=%zz', 'x=%', 'page=1%00', 'x=%84%AA', '%ff=1', 'x=page[]=9', 'x=1&y=[page]=9']) assert.equal(await send('GET', `/api/users?${q}`), 400, q);
    for (const b of ['name=a&name=b', 'name[]=a', 'name=a&isAdmin=1', 'name=a;isAdmin=1', 'name=%ff%zz', 'age=3', '?name=a', 'name=%84%AA', 'name=a[]=1']) assert.equal(await send('POST', '/api/users', { body: b, type: FORM }), 400, b);
    for (const b of ['name=a&NAME[$ne]=b', 'name=a&Name=b']) assert.equal(await send('PATCH', '/loose', { body: b, type: FORM }), 400, b);
  });

  test('JSON bodies: one reading only, of the type the app would parse', async () => {
    const { send } = await shield({ routes: ROUTES });
    for (const body of [
      '{"name":"a","name":"b"}', '{"name":"a","n\\u0061me":"b"}', '{"name":"a","address":{"city":"x","city":{"$ne":1}}}', '{"name":{"$ne":null}}', '{"name":["a"]}', '["a"]', 'null', '"x"', '{"name":"a"', '',
      `{"name":"${'x'.repeat(21)}"}`, '{"name":"a","age":1e400}', '{"name":"a","age":1.5}', '{"name":"a\\u0000"}', '{"name":"\\ud800"}', '{"name":"a","Name":"b"}', '{"name":"a","__proto__":{"x":1}}',
      Buffer.from([0x7b, 0x22, 0x6e, 0x61, 0x6d, 0x65, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]),
    ]) assert.equal(await send('POST', '/api/users', { body }), 400, String(body));
    assert.equal(await send('PATCH', '/loose', { body: '{"name":"a","NAME":{"$ne":1}}' }), 400);
    assert.equal(await send('POST', '/api/users'), 400, 'no body: name is required');
    assert.equal(await send('POST', '/api/users/me', { body: '{}' }), 405);
    assert.equal(await send('GET', '/api/users', { body: '{"a":1}' }), 400, 'a route without a declared body takes none');
    const body = '{"name":"a"}';
    for (const type of ['text/plain', 'application/json, text/plain', 'application/jsonx', 'application/json; charset=utf-16', 'application/json; charset=iso-8859-1', 'application/json; charset=utf-8; charset=utf-7', 'multipart/form-data; boundary=x', '']) assert.ok([400, 415].includes(await send('POST', '/api/users', { body, type })), type);
    for (const pollutionGuard of [true, false]) {
      const t = await shield({ routes: ROUTES, pollutionGuard });
      assert.ok([400, 415].includes(await t.send('POST', '/api/users', { body, headers: { 'content-encoding': 'gzip' } })));
    }
  });

  test('report: everything passes, and says what would not', async () => {
    const { send, events } = await shield({ routes: ROUTES, routesMode: 'report', onlyDeclared: true });
    assert.equal(await send('POST', '/api/users', { body: '{"name":"a","isAdmin":true}' }), 200);
    assert.equal(await send('GET', '/api/users?page=0'), 200);
    assert.equal(await send('PUT', '/api/users'), 200);
    assert.equal(await send('GET', '/elsewhere'), 200);
    assert.equal(await send('POST', '/api/users', { body: 'x', type: 'text/plain' }), 200);
    assert.deepEqual(events.map((e) => `${e.type} ${e.detail}`), [
      'schema_rejected POST /api/users: body.isAdmin: unknown field (report)',
      'schema_rejected GET /api/users: query.page: must be between 1 and 100 (report)',
      'undeclared_route GET, POST declared (report)',
      'undeclared_route no such route (report)',
      'schema_rejected POST /api/users: body: not JSON or a form (Content-Type) (report)',
    ]);
  });

  test('onlyDeclared: other paths are a 404', async () => {
    const { send } = await shield({ routes: ROUTES, onlyDeclared: true });
    assert.equal(await send('GET', '/api/users'), 200);
    assert.equal(await send('GET', '/admin'), 404);
    assert.equal(await send('GET', '/api/users/5/keys'), 404);
  });

  test('schemas as JSON (shield.json) say the same', async () => {
    const routes = JSON.parse(`{
      "POST /api/users": { "body": {
        "name": { "type": "string", "max": 20, "pattern": "[a-z]+" },
        "type": { "type": "enum", "values": ["a", "b"], "optional": true },
        "tags": { "type": "array", "items": { "type": "string" }, "max": 2, "optional": true },
        "address": { "type": "object", "fields": { "city": { "type": "string" } }, "optional": true } } },
      "GET /api/users/:id": { "params": { "id": { "type": "uuid" } }, "query": { "full": { "type": "boolean", "optional": true } } }
    }`);
    const { send } = await shield({ routes });
    assert.equal(await send('POST', '/api/users', { body: '{"name":"kim","type":"a","tags":["x"],"address":{"city":"s"}}' }), 200);
    for (const body of ['{"name":"kim1"}', '{"name":"1kim"}', '{"name":"kim\\n"}', '{"name":"kim","type":"c"}', '{"name":"kim","tags":["1","2","3"]}', '{"name":"kim","address":{"city":"s","x":1}}']) assert.equal(await send('POST', '/api/users', { body }), 400, body);
    assert.equal(await send('GET', '/api/users/7f3c1f0e-2f4b-4c8e-9d63-0a1b2c3d4e5f?full=true'), 200);
    assert.equal(await send('GET', '/api/users/1'), 400);
  });

  test('mistakes in the configuration stop Shield', () => {
    const make = (routes, o) => () => createShield({ upstream: 'http://127.0.0.1:1', env: 'test', routes, ...o });
    for (const [routes, message] of [
      [[], /shield\.routes must be an object/],
      [{ '/users': {} }, /expected a method and a path/],
      [{ 'get /users': {} }, /expected a method and a path/],
      [{ 'HEAD /users': {} }, /HEAD goes with GET/],
      [{ 'POST /users': { bdy: {} } }, /unknown option "bdy"/],
      ...['/a%20b', '/a//b', '/users/{id}', '/users/<int:id>', '/users/[id]', '/files/*path', '/files/**', '/users/(x)', '/users.:format', '/a:b', '/a?b', '/:id?', '/a;b'].map((p) => [{ [`POST ${p}`]: {} }, /bad path segment|bad or repeated parameter/]),
      [{ 'GET /*/x': {} }, /must be the last segment/],
      [{ 'GET /a/:id': { params: { ide: s.int() } } }, /the path has no :ide/],
      [{ 'GET /Users': {}, 'GET /users/': {} }, /declared twice/],
      [{ 'POST /a': { body: { x: 'string' } } }, /body\.x: expected a schema/],
      [{ 'POST /a': { body: { x: { type: 'strng' } } } }, /unknown type "strng"/],
      [{ 'POST /a': { body: { x: { type: 'string', maximum: 3 } } } }, /unknown option "maximum"/],
      [{ 'POST /a': { body: { x: { type: 'constructor' } } } }, /unknown type/],
    ]) assert.throws(make(routes), message, JSON.stringify(routes));
    assert.throws(make({}, { routesMode: 'log' }), /routesMode must be/);
    assert.throws(make(undefined, { onlyDeclared: true }), /need shield\.routes/);
  });

  // An audit ran each of these through Shield to a real app that read it as something the schema does not allow
  test('audit: a request that some framework reads as more than it says is refused', async () => {
    const { send } = await shield({ pollutionGuard: false, paths: { allowSemicolon: true }, routes: {
      ...ROUTES,
      'GET /items': { query: { page: s.int({ max: 9 }).optional(), user_name: s.string({ max: 5 }).optional() } },
      'POST /items/import': { body: 'any' },
      'POST /items/:id': { params: { id: s.int() }, body: { user: s.string({ max: 5 }) } },
      'PATCH /tagged': { body: { 'tags[]': s.array(s.string()).optional(), 'a.b': s.string().optional() } },
      'POST /files/*': { body: { a: s.string() } },
      'POST /login.php': { body: { a: s.string() } },
      'GET /카페/:x': {},
      'GET /': {},
    } });
    const a = { body: '{"name":"a"}' };
    // Laravel, Rails, PHP, Go, Flask: the query as fields of the body
    for (const q of ['role=admin', 'isAdmin=1', 'name=x', 'utm_source=x']) assert.equal(await send('POST', `/api/users?${q}`, a), 400, q);
    // a looser route than the app's, or a path that only the app takes for a declared one
    for (const p of ['/items/import.json', '/items/%69mport', '/items/IMPORT', '/items/import.x', '/items/import/', '/items/', '/files/', '/files', '/index.php/items/5', '/x/index.php/items/5', '/login.php/x', '/LOGIN.php', '/api/users.a_b', '/api/users.jsonjsonjson', '/api/users%2ejson', '/api/%2575sers', '/api/users/index.php']) {
      const status = await send('POST', p, { body: '{"isAdmin":true}' });
      if (p === '/files') assert.equal(status, 200, 'not below /files/');
      else assert.equal(status, 400, p);
    }
    for (const p of ['/api/users/ME', '/api/users/me.json', '/api/users/m%65', '/api/users/me%3Bx', '/api/users/me/', '/api/users/5/', '/index.php', '/index.html']) assert.equal(await send('GET', p), 400, p);
    assert.equal(await send('GET', '/%EC%B9%B4%ED%8E%98/a%20b'), 200);
    assert.equal(await send('GET', '/%ec%b9%b4%ed%8e%98/a'), 200);
    assert.equal(await send('GET', '/'), 200);
    // names that some parser reduces to a declared one
    for (const q of ['[page]=99', '[page][$gt]=1', '[[page=99', 'page]=99', ']page=99', 'user[name=toolong', 'filter.page=99', '!page=99', '_page=1', 'pa_ge=99', 'userName=toolong', 'user.name=toolong', 'user%20name=toolong', '[_method]=DELETE', '?page=99', 'p%C3%A4ge=1']) assert.equal(await send('GET', `/items?${q}`), 400, q);
    assert.equal(await send('GET', '/items?utm_source=a&_ga=1.2&gclid=x-y'), 200);
    assert.equal(await send('GET', '/api/users/5?id=6'), 400, 'a query named as the path parameter');
    for (const b of ['name=a&[name]=b', 'name=a&filter.name=b', 'name=a&!name=b']) assert.equal(await send('PATCH', '/loose', { body: b, type: FORM }), 400, b);
    assert.equal(await send('PATCH', '/tagged', { body: 'tags[]=a&tags[]=b&a.b=c', type: FORM }), 200, 'a declared name may have brackets');
    assert.equal(await send('PATCH', '/tagged', { body: 'tags=a', type: FORM }), 400);
    // OPTIONS
    assert.equal(await send('OPTIONS', '/api/users/5', { body: '{"isAdmin":true}' }), 400);
    assert.equal(await send('OPTIONS', '/api/users/abc'), 400);
    assert.equal(await send('OPTIONS', '/items?page=99'), 400);
    assert.equal(await send('OPTIONS', '/items?page=5'), 200);
    // the method, from a body
    for (const o of [{ body: '{"name":"a","_method":"DELETE"}' }, { body: 'name=a&_method=DELETE', type: FORM }]) assert.equal(await send('PATCH', '/loose', o), 400);
    for (const b of ['_method=DELETE', 'a=1&_METHOD=x', '[_method]=DELETE', '.method=DELETE']) assert.equal(await send('POST', '/upload', { body: b, type: FORM }), 400, b);
    assert.equal(await send('POST', '/upload', { body: 'a[b]=1&!x=2&method=cash', type: FORM }), 200);
    assert.equal(await send('GET', '/items?method=cash'), 200);
    // JSON under a form's name, a byte-order mark in a form, Unicode case
    for (const b of ['{"name":"waytoolong","x":"&name=a&"}', ' ["x&name=a&"]', '\ufeffname=a']) assert.equal(await send('PATCH', '/loose', { body: b, type: FORM }), 400, b);
    assert.equal(await send('PATCH', '/loose', { body: '{"name":"a","\u017fecret":1}' }), 200);
    for (const k of ['NAME', 'na_me', 'nam\u212a']) assert.equal(await send('PATCH', '/loose', { body: `{"name":"a","${k}":"b"}` }), k === 'nam\u212a' ? 200 : 400, k);
  });

  test('a literal is matched before a parameter, and a parameter before "*", whatever the order declared', () => {
    const r = new ShieldRoutes({ 'GET /*': {}, 'GET /a/:x': {}, 'GET /a/b': {}, 'GET /:x/b': {} });
    const name = (u) => r.match('GET', u)?.route.name;
    assert.deepEqual(['/a/b', '/a/c', '/c/b', '/c', '/c/d/e'].map(name), ['GET /a/b', 'GET /a/:x', 'GET /:x/b', 'GET /*', 'GET /*']);
  });

  test('repeatedKey: found at any depth and spelling, not in values or arrays, in linear time', () => {
    for (const t of ['{"a":1,"a":2}', '[{"b":{"a":[],"a":1}}]', '{"a":"\\"","\\u0061":1}', '{"":1,"":2}', '{"a":{"x":1},"b":[{"x":1}],"a":0}']) assert.notEqual(repeatedKey(t), null, t);
    for (const t of ['{"a":"a","b":"a"}', '[{"a":1},{"a":1}]', '{"a":{"a":{"a":1}}}', '{"a":["a","a","b"],"b":"\\\\"}', '"a"', '{}', '[[],{},[{}]]', '{"a":"{\\"a\\":1,\\"a\\":1}"}']) assert.equal(repeatedKey(t), null, t);
    const deep = '{"a":['.repeat(200_000) + '1' + ']}'.repeat(200_000);
    const start = process.cpuUsage();
    assert.equal(repeatedKey(deep), null);
    assert.ok(process.cpuUsage(start).user < 1_500_000);
  });
});
