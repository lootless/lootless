// Shield's route schemas in front of a real Express app: requests changed at random, until one that Shield passes is
// read by the app as something the schema does not allow. It found what the hand-written tests (test/shield-routes)
// did not: a path with "#", a form that starts with "?", "]=" in a value, percent-encoded bytes that are not UTF-8.
// A failure prints the seed and the request: SHIELD_FUZZ_SEED=<seed> repeats it, SHIELD_FUZZ_MS runs it for longer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createShield, s } from '../../src/shield.js';

const SEED = Number(process.env.SHIELD_FUZZ_SEED ?? Math.floor(Math.random() * 2 ** 31));
const MS = Number(process.env.SHIELD_FUZZ_MS ?? 8000);

/** mulberry32 */
let state = SEED;
function random(n) {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return (((t ^ (t >>> 14)) >>> 0) / 2 ** 32 * n) | 0;
}
const pick = (a) => a[random(a.length)];
const JUNK = ['%20', '%00', '+', '[', '[]', '[$ne]', '%5B', '%5D', '.', '..', ';', '&', '=', '%3D', '%26', '"', '\\', '\\u0061', '\\"', ',', '{', '}', ':', '%C2%A0', '%EF%BB%BF', '%25', '%2561',
  '[page]=9&', '[name]=x&', '.page=9', '/me', '/ME', '.json', '/index.php', '[]=', '=1', '&age[]=1', 'A', 'PAGE', 'page', 'role', 'admin', 'name', 'age', 'isAdmin', '1', '-1', '1e9', '0x1', 'null', 'true', '//', '/', '.json', '?', '#', '_', '\t', '%09', '%0a', 'é', '%C5%BF', '%E2%84%AA', '_method', 'DELETE'];
/** Where to change x: mostly at an edge or next to a delimiter, where parsers part ways. */
function place(x) {
  if (random(4) === 0) return random(x.length + 1);
  const edges = [0, x.length];
  for (let i = 0; i < x.length; i++) if ('?&=/;:,"{}[]'.includes(x[i])) edges.push(i, i + 1);
  return pick(edges);
}
function change(x) {
  for (let i = pick([1, 1, 1, 2, 2, 3]); i > 0; i--) {
    const at = place(x);
    const how = pick([0, 0, 0, 1, 2, 3]); // insert, remove, change case, percent-encode
    if (how === 0) x = x.slice(0, at) + pick(JUNK) + x.slice(at);
    else if (how === 1) x = x.slice(0, at) + x.slice(at + 1 + random(3));
    else if (how === 2) x = x.slice(0, at) + x.slice(at).replace(/[a-z]/i, (c) => (c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase()));
    else x = x.slice(0, at) + (x[at] ? `%${x.charCodeAt(at).toString(16).padStart(2, '0')}` : '') + x.slice(at + 1);
  }
  return x;
}

const integer = (v, min, max) => (typeof v === 'number' || (typeof v === 'string' && /^-?\d+(\.0*)?$/.test(v))) && Number(v) >= min && Number(v) <= max;
/** What the app read that the schema does not allow, or null. An empty optional parameter is allowed. */
function gap({ handler, query, body, params }) {
  if (handler === 'delete') return 'a method that was not declared';
  if (handler === 'list') {
    if (query.page !== undefined && query.page !== '' && !integer(query.page, 1, 100)) return 'query.page';
    if (query.role !== undefined && !['', 'user', 'editor'].includes(query.role)) return 'query.role';
  }
  if (handler === 'me' && Object.keys(params).length) return 'params of /me';
  if (handler === 'get' && !integer(params.id, 1, Infinity)) return 'params.id';
  if (handler === 'create') {
    if (typeof body?.name !== 'string' || body.name.length > 20) return 'body.name';
    if (body.age !== undefined && body.age !== '' && !integer(body.age, 0, 150)) return 'body.age';
    if (Object.keys(body).some((k) => k !== 'name' && k !== 'age')) return 'an undeclared field';
  }
  return null;
}

test(`Shield passes nothing that Express reads as outside the schema (seed ${SEED})`, { timeout: MS + 30_000 }, async () => {
  const app = express();
  app.set('query parser', 'extended');
  // an app that parses whatever it is sent, as the most permissive ones do
  const form = express.urlencoded({ extended: true });
  const json = express.json({ strict: false, type: '*/*' });
  app.use((req, res, next) => (/urlencoded/i.test(req.headers['content-type'] ?? '') ? form : json)(req, res, next));
  let read = null;
  const on = (handler) => (req, res) => {
    read = { handler, query: req.query, body: req.body, params: req.params };
    res.end('ok');
  };
  app.get('/api/users', on('list'));
  app.post('/api/users', on('create'));
  app.get('/api/users/me', on('me'));
  app.get('/api/users/:id', on('get'));
  app.delete('/api/users/:id', on('delete'));
  app.use(on('elsewhere'));
  app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
    read = { handler: 'error' };
    res.end();
  });
  const upstream = await new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => resolve(server));
  });
  const shield = await createShield({
    upstream: `http://127.0.0.1:${upstream.address().port}`,
    env: 'test',
    rateLimit: false,
    csrf: false,
    paths: { allowSemicolon: true },
    onEvent() {},
    routes: {
      'GET /api/users': { query: { page: s.int({ min: 1, max: 100 }).optional(), role: s.enum(['user', 'editor']).optional() } },
      'POST /api/users': { body: { name: s.string({ max: 20 }), age: s.int({ min: 0, max: 150 }).optional() } },
      'GET /api/users/me': {},
      'GET /api/users/:id': { params: { id: s.int({ min: 1 }) } },
    },
  }).listen(0);
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const send = ([method, path, type, body]) => new Promise((resolve) => {
    read = null;
    let req;
    try {
      req = http.request({ agent, host: '127.0.0.1', port: shield.address().port, method, path, headers: { host: 'localhost', ...(body === undefined ? {} : { 'content-type': type, 'content-length': Buffer.byteLength(body) }) } }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      });
    } catch {
      return resolve(null); // not a request Node's client sends
    }
    req.on('error', () => resolve(null)).end(body);
  });
  const reached = {};
  try {
    const end = Date.now() + MS;
    // a slow machine gets longer, for the check at the end
    const enough = () => ['list', 'create', 'get'].every((handler) => reached[handler] > 20);
    while (Date.now() < end || (!enough() && Date.now() < end + 20_000)) {
      const kind = random(4);
      const users = random(3) ? '/api/users' : change('/api/users');
      const request = [
        () => ['GET', change('/api/users?page=2&role=user')],
        () => ['GET', change(pick(['/api/users/5', '/api/users/5', '/api/users/me']))],
        () => ['POST', users, pick(['application/json', 'application/json', 'application/json; charset=utf-8', 'text/plain', 'application/JSON', change('application/json')]), change('{"name":"kim","age":3}')],
        () => ['POST', users, 'application/x-www-form-urlencoded', change('name=kim&age=3')],
      ][kind]();
      if ((await send(request)) !== 200 || !read) continue;
      reached[read.handler] = (reached[read.handler] ?? 0) + 1;
      const what = gap(read);
      assert.equal(what, null, `${what}: ${JSON.stringify(request)} was read as ${JSON.stringify(read)} (seed ${SEED})`);
    }
    // the test means something only if requests reached the handlers
    for (const handler of ['list', 'create', 'get']) assert.ok(reached[handler] > 20, `${handler} was reached ${reached[handler] ?? 0} times`);
  } finally {
    agent.destroy();
    await new Promise((r) => shield.close(r));
    await new Promise((r) => upstream.close(r));
  }
});
