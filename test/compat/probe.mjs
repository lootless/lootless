// Compatibility probe: common libraries, imported and prepared at startup as an app would, then used after the
// protection layer is on. Prints { operation: 'ok' | 'refused' | 'error: ...' } as JSON.
//   node probe.mjs none|default|strict          (lockdown layer in this process)
//   lootless-start --allow-addons probe.mjs default    (the permission model and V8 flags, then the default lockdown)
import http from 'node:http';
import { lockdown } from '../../src/lockdown.js';

const layer = process.argv[2] ?? 'none';

// Each library is loaded on its own: under lootless-start, one that generates code while loading fails right there
const startup = {};
const load = async (name, pick = (m) => m.default ?? m) => {
  try {
    return pick(await import(name));
  } catch (e) {
    startup[name] = e;
    return null;
  }
};
const express = await load('express');
const Fastify = await load('fastify');
const ejs = await load('ejs');
const Handlebars = await load('handlebars');
const pug = await load('pug');
const nunjucks = await load('nunjucks');
const Ajv = await load('ajv');
const { z } = (await load('zod', (m) => m)) ?? {};
const Joi = await load('joi');
const _ = await load('lodash');
const axios = await load('axios');
const jwt = await load('jsonwebtoken');
const pino = await load('pino');
const winston = await load('winston');
const pg = await load('pg');
const mysql = await load('mysql2/promise');
const Database = await load('better-sqlite3');
const bcrypt = await load('bcrypt');
const mongoose = await load('mongoose');
const knex = await load('knex');
const { graphql, buildSchema } = (await load('graphql', (m) => m)) ?? {};
const IOServer = await load('socket.io', (m) => m.Server);
const nodemailer = await load('nodemailer');
const dayjs = await load('dayjs');
const uuid = await load('uuid', (m) => m.v4);
const prepare = (f) => {
  try {
    return f();
  } catch (e) {
    return e;
  }
};

// prepared at startup, before lockdown, as an app can do
const ejsPre = prepare(() => ejs.compile('<p><%= name %></p>'));
const hbsPre = prepare(() => {
  const t = Handlebars.compile('<p>{{name}}</p>');
  t({ name: 'warm' }); // handlebars compiles on first call
  return t;
});
const pugPre = prepare(() => pug.compile('p= name'));
const ajvPre = prepare(() => new Ajv().compile({ type: 'object', properties: { a: { type: 'number' } } }));
const fastifyPre = await (async () => {
  try {
    const f = Fastify();
    f.get('/x', { schema: { response: { 200: { type: 'object', properties: { ok: { type: 'boolean' } } } } } }, async () => ({ ok: true }));
    await f.ready();
    return f;
  } catch (e) {
    return e;
  }
})();

if (layer === 'default') lockdown({ log() {} });
else if (layer === 'strict') lockdown({ strict: true, log() {} });

const results = {};
const check = async (name, f) => {
  try {
    const r = await f();
    if (r instanceof Error) throw r; // prepared at startup, and that failed
    results[name] = 'ok';
  } catch (e) {
    const msg = String(e?.message ?? e);
    results[name] = /lockdown|ERR_ACCESS_DENIED|code generation from strings|Code generation from strings/i.test(msg + (e?.code ?? '')) ? 'refused' : `error: ${msg.slice(0, 80)}`;
  }
};
const server = http.createServer((q, r) => r.end('pong')).listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const port = server.address().port;
// operations that need a server answer "no server" when they work: that counts as ok
const offline = async (f) => {
  try {
    await f();
  } catch (e) {
    if (!/ECONNREFUSED|connect|timed? ?out/i.test(String(e?.message) + (e?.code ?? ''))) throw e;
  }
};

await check('express: route and request', async () => {
  const a = express();
  a.get('/', (q, r) => r.json({ ok: 1 }));
  const s = a.listen(0, '127.0.0.1');
  await new Promise((r) => s.once('listening', r));
  await (await fetch(`http://127.0.0.1:${s.address().port}/`)).text();
  s.close();
});
await check('fastify: ready before', async () => (fastifyPre instanceof Error ? fastifyPre : (await fastifyPre.inject('/x')).body));
await check('fastify: new instance after', async () => {
  const f = Fastify();
  f.get('/x', async () => ({ ok: true }));
  await f.ready();
  if ((await f.inject('/x')).statusCode !== 200) throw new Error('fastify failed');
});
await check('ejs: compiled before', () => (ejsPre instanceof Error ? ejsPre : ejsPre({ name: 'a' })));
await check('ejs: render after', () => ejs.render('<p><%= name %></p>', { name: 'a' }));
await check('handlebars: compiled before', () => (hbsPre instanceof Error ? hbsPre : hbsPre({ name: 'a' })));
await check('handlebars: compile after', () => Handlebars.compile('<p>{{name}}</p>')({ name: 'a' }));
await check('pug: compiled before', () => (pugPre instanceof Error ? pugPre : pugPre({ name: 'a' })));
await check('pug: compile after', () => pug.render('p= name', { name: 'a' }));
await check('nunjucks: render', () => nunjucks.renderString('<p>{{ name }}</p>', { name: 'a' }));
await check('ajv: compiled before', () => (ajvPre instanceof Error ? ajvPre : ajvPre({ a: 1 })));
await check('ajv: compile after', () => new Ajv().compile({ type: 'number' })(1));
await check('zod', () => z.object({ a: z.string() }).parse({ a: 'x' }));
await check('joi', () => Joi.object({ a: Joi.string() }).validate({ a: 'x' }));
await check('lodash: utilities', () => _.chunk([1, 2, 3], 2));
await check('lodash: template', () => _.template('<%= a %>')({ a: 1 }));
await check('axios', async () => (await axios.get(`http://127.0.0.1:${port}/`)).data);
await check('jsonwebtoken', () => jwt.verify(jwt.sign({ a: 1 }, 'k'), 'k'));
await check('pino', () => pino({ level: 'silent' }).info('x'));
await check('winston', () => winston.createLogger({ transports: [new winston.transports.Console({ silent: true })] }).info('x'));
await check('pg', () => offline(async () => {
  const p = new pg.Pool({ host: '127.0.0.1', port: 1, connectionTimeoutMillis: 500 });
  try {
    await p.query('select 1');
  } finally {
    await p.end();
  }
}));
await check('mysql2', () => offline(async () => {
  const c = await mysql.createConnection({ host: '127.0.0.1', port: 1, connectTimeout: 500 });
  await c.query('select 1');
}));
await check('better-sqlite3', () => {
  const d = new Database(':memory:');
  return d.prepare('select 1 + 1 as x').get().x;
});
await check('bcrypt', async () => bcrypt.compare('a', await bcrypt.hash('a', 4)));
await check('mongoose', () => {
  const M = mongoose.model(`T${Math.random().toString(36).slice(2)}`, new mongoose.Schema({ a: String }));
  return new M({ a: 'x' }).a;
});
await check('knex', () => knex({ client: 'pg' })('t').where({ a: 1 }).toString());
await check('graphql', async () => graphql({ schema: buildSchema('type Query { a: Int }'), source: '{ a }', rootValue: { a: 1 } }));
await check('socket.io', async () => {
  const s = http.createServer();
  const io = new IOServer(s);
  s.listen(0, '127.0.0.1');
  await new Promise((r) => s.once('listening', r));
  io.close();
});
await check('nodemailer', async () => nodemailer.createTransport({ jsonTransport: true }).sendMail({ from: 'a@x.test', to: 'b@x.test', text: 'x' }));
await check('dayjs', () => dayjs(0).toISOString());
await check('uuid', () => uuid());
server.close();
for (const [name, e] of Object.entries(startup)) {
  const verdict = /ERR_ACCESS_DENIED|code generation from strings/i.test(String(e?.message) + (e?.code ?? '')) ? 'refused' : `error: ${String(e?.message).slice(0, 80)}`;
  results[`load ${name}`] = verdict;
  for (const k of Object.keys(results)) if (k.startsWith(`${name}:`)) results[k] = verdict; // operations on a library that did not load
}
process.stdout.write(`${JSON.stringify(results)}\n`);
process.exit(0);
