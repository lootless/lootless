// Type tests: compiled with `tsc -p test/types/tsconfig.json`, never executed.
// Each `@ts-expect-error` line proves that a misuse is rejected; tsc fails if the error disappears.
import { createApp, App, html, unsafeRaw, safeUrl, jsonScript, escapeHtml, isSafeHtml, s, validate, ValidationError, sql, HttpError, ConfigError } from 'lootless';
import type { Context, Infer, SafeHtml, PermissionReport } from 'lootless';
import {
  createIsolation,
  dbAdapters,
  startSandboxHost,
  Broker,
  BrokerError,
  CapabilityIssuer,
  CapabilityVerifier,
  CapabilityError,
  SandboxPool,
  CellPool,
  WasmPool,
  ENGINE_SHA256,
} from 'lootless/isolation';
import type { SandboxContext, VerifiedCapability } from 'lootless/isolation';
import { serveCluster } from 'lootless/cluster';
import { createShield, Shield } from 'lootless/shield';
import {
  createVault,
  Vault,
  VaultError,
  startKeyServer,
  createSealedReader,
  memoryKeyStore,
  generateVaultKey,
  generateSealingKeyPair,
  generateSigningKeyPair,
} from 'lootless/vault';
import { asUser, checkCrossUser } from 'lootless/testing';

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
declare function expectType<T extends true>(): void;
declare function sink(...values: unknown[]): void;

interface User {
  id: string;
  role: 'admin' | 'member';
}
declare const db: import('node:sqlite').DatabaseSync;
declare function findUser(sid: string | undefined): Promise<User | null>;

// ───────────────────────── schemas ─────────────────────────

function schemas() {
  const note = s.object({
    title: s.string({ max: 200 }),
    tags: s.array(s.string()).optional(),
    pinned: s.boolean().default(false),
    kind: s.enum(['text', 'list']),
    count: s.int({ min: 0 }),
    meta: { source: s.email() },
  });
  type Note = Infer<typeof note>;
  expectType<Equal<Note, { title: string; pinned: boolean; kind: 'text' | 'list'; count: number; meta: { source: string }; tags?: string[] }>>();

  const shape = { id: s.uuid(), limit: s.number().optional() };
  expectType<Equal<Infer<typeof shape>, { id: string; limit?: number }>>();

  const v = validate({ a: s.string() }, { a: 'x' }, { coerce: true });
  expectType<Equal<typeof v, { a: string }>>();

  // @ts-expect-error a default must match the schema's type
  s.int().default('ten');
  // @ts-expect-error s.int has no `int` option
  s.int({ int: false });
  // @ts-expect-error pattern must be a RegExp
  s.string({ pattern: '^a' });
  // @ts-expect-error validate needs a schema or shape
  validate('string', {});

  try {
    validate(note, {});
  } catch (e) {
    if (e instanceof ValidationError) sink(e.issues[0]?.path, e.issues[0]?.message);
  }
}

// ───────────────────────── html / sql ─────────────────────────

function templates() {
  const page: SafeHtml = html`<p>${'<b>'}</p>${[html`<i>x</i>`, 1, null]}`;
  const raw = unsafeRaw('<hr>');
  const data = jsonScript('state', { a: 1 });
  const url: string = safeUrl('javascript:alert(1)');
  const esc: string = escapeHtml('<');
  const maybe: unknown = page;
  if (isSafeHtml(maybe)) sink(maybe.toString());
  sink(raw, data, url, esc);
  // @ts-expect-error a plain object is not SafeHtml
  const fake: SafeHtml = { toString: () => '<script>' };
  sink(fake);

  const q = sql`SELECT * FROM notes WHERE owner = ${'u1'} AND id IN ${sql.in([1, 2])} ORDER BY ${sql.ident('created_at', ['created_at'])}`;
  sink(q.text, q.mysql, q.values);
  // @ts-expect-error objects cannot be bound
  sql`SELECT ${{ a: 1 }}`;
  // @ts-expect-error undefined cannot be bound (use null)
  sql`SELECT ${undefined}`;
  // @ts-expect-error sql is a tagged template only
  sql('SELECT 1');
  // @ts-expect-error sql.in takes scalars, not fragments
  sql.in([sql`1`]);
}

// ───────────────────────── app ─────────────────────────

async function app() {
  const app = createApp({
    env: 'development',
    secret: 'x'.repeat(32),
    allowedHosts: ['example.com'],
    authenticate: (ctx) => findUser(ctx.cookies.getSigned('sid')),
    limits: { body: 1024 },
    rateLimit: { max: 100, windowMs: 60_000 },
    csp: { 'img-src': ["'self'", 'https://cdn.example.com'], 'upgrade-insecure-requests': false },
    cspMode: 'report-only',
    cors: { origins: ['https://app.example.com'], credentials: true, methods: ['get', 'POST'] },
    trustProxy: true,
    redirectHosts: ['accounts.example.com'],
    logger: console,
    onSecurityEvent: (e) => {
      if (e.type === 'csrf_rejected') sink(e.reason);
      if (e.type === 'invalid_host') sink(e.host);
    },
  });
  expectType<Equal<typeof app, App<User>>>();

  // @ts-expect-error unknown app option (the runtime throws for typos)
  createApp({ allowedHost: ['example.com'] });
  // @ts-expect-error cspMode is 'enforce' | 'report-only'
  createApp({ cspMode: 'off' });
  // @ts-expect-error rateLimit is an options object or false
  createApp({ rateLimit: true });
  // @ts-expect-error unknown limits key
  createApp({ limits: { files: 1 } });

  // private route without options: user is User, params come from the path
  app.get('/notes/:id', (ctx) => {
    expectType<Equal<typeof ctx.user, User>>();
    expectType<Equal<typeof ctx.params, { id: string }>>();
    // @ts-expect-error no query schema: ctx.query is empty
    const q: string = ctx.query.page;
    sink(q);
    return { id: ctx.params.id };
  });

  // public route with schemas: ctx.user is null, input types come from the schemas
  app.post(
    '/notes/:id',
    {
      public: true,
      params: { id: s.uuid() },
      query: { draft: s.boolean().optional() },
      body: { title: s.string({ max: 200 }), tags: s.array(s.string()).optional() },
      rateLimit: { max: 10 },
      bodyLimit: 4096,
      csrf: false,
    },
    async (ctx) => {
      expectType<Equal<typeof ctx.user, null>>();
      expectType<Equal<typeof ctx.params, { id: string }>>();
      expectType<Equal<typeof ctx.query, { draft?: boolean }>>();
      expectType<Equal<typeof ctx.body, { title: string; tags?: string[] }>>();
      ctx.cookies.set('seen', 1, { maxAge: 60, sameSite: 'Strict', signed: true });
      ctx.status(201).header('X-Note', ctx.params.id);
      return html`<p>${ctx.body.title}</p>`;
    },
  );

  app.get('/files/*', { public: true }, (ctx) => {
    expectType<Equal<typeof ctx.params, { '*': string[] }>>();
    ctx.text(ctx.params['*'].join('/'));
  });

  app.put('/notes/:id', { allow: (user) => user.role === 'admin', body: s.object({ title: s.string() }) }, (ctx) => {
    expectType<Equal<typeof ctx.user, User>>();
    ctx.json({ ok: true, csrf: ctx.csrfToken(), nonce: ctx.nonce }, 200);
  });

  app.post('/upload', { upload: { types: ['image/png', 'application/pdf'], maxFileBytes: 1_000_000 } }, (ctx) => {
    const [file] = ctx.files;
    if (!file) throw new HttpError(400, 'file required');
    sink(file.id, file.sha256, file.clientName, file.data.length, file.type);
    ctx.redirect('/done');
  });

  app.delete('/notes/:id', (ctx) => {
    ctx.redirect(new URL('https://accounts.example.com/x'), 302);
  });
  app.route('patch', '/x', { public: true }, () => undefined);
  app.static('/assets', './public');

  // @ts-expect-error unknown route option
  app.get('/a', { public: true, pubic: true }, () => null);
  // @ts-expect-error public must be true or omitted
  app.get('/b', { public: false }, () => null);
  // @ts-expect-error a public route cannot have allow
  app.get('/c', { public: true, allow: () => true }, () => null);
  // @ts-expect-error GET routes cannot have a body schema
  app.get('/d', { public: true, body: { a: s.string() } }, () => null);
  // @ts-expect-error GET routes cannot accept uploads
  app.get('/e', { upload: { types: ['image/png'] } }, () => null);
  // @ts-expect-error csrf can only be false
  app.post('/f', { csrf: true }, () => null);
  // @ts-expect-error upload types are an allow-list of supported types
  app.post('/g', { upload: { types: ['image/svg+xml'] } }, () => null);
  // @ts-expect-error handlers may not return raw strings
  app.get('/h', { public: true }, () => 'hello');
  // @ts-expect-error ctx.html only accepts html`...`
  app.get('/i', { public: true }, (ctx) => ctx.html('<p>hi</p>'));
  // @ts-expect-error HEAD/OPTIONS routes are not supported
  app.route('HEAD', '/j', { public: true }, () => null);
  // @ts-expect-error allow receives the authenticated user type
  app.get('/k', { allow: (user: { name: number }) => true }, () => null);

  const server = await app.listen(3000, '0.0.0.0');
  server.close();
  const report: PermissionReport = app.permissions();
  sink(report.routes[0]?.ops[0]?.access, report.unused, app.formatPermissions(), app.dev);

  const err = new HttpError(404);
  sink(err.status, err.expose, new HttpError(500, 'x', { expose: true }));

  const ctxType = (ctx: Context<User>) => ctx.user.id;
  sink(ctxType);
}

// ───────────────────────── isolation ─────────────────────────

async function isolation() {
  const store = memoryKeyStore();
  const vault = createVault({ keys: [{ id: 'k1', key: generateVaultKey() }], fields: { 'notes.text': {}, 'users.email': { index: true, normalize: 'email' } }, indexKey: generateVaultKey(), store, env: 'development' });
  const iso = createIsolation({ capability: { mode: 'ed25519', ttlMs: 5000, maxUses: 10 }, onEvent: (e) => sink(e.type), env: 'development', vault });

  iso.broker.define('notes.list', { access: 'read', owner: (n) => n.owner }, (cap) => {
    expectType<Equal<typeof cap, VerifiedCapability>>();
    return [{ owner: cap.sub }];
  });
  iso.broker.define(
    'notes.search',
    { access: 'read', shared: true, args: { q: s.string({ max: 50 }), limit: s.int().optional() } },
    async (_cap, args, { vault: v }) => {
      expectType<Equal<typeof args, { q: string; limit?: number }>>();
      if (v) sink(await v.seal('notes.text', 'r1', 'secret'), await v.open('notes.text', 'r1', null));
      return [];
    },
  );
  // @ts-expect-error owner and shared are mutually exclusive
  iso.broker.define('a.b', { access: 'read', owner: (r) => r.o, shared: true }, () => null);
  // @ts-expect-error one of owner / shared is required
  iso.broker.define('a.c', { access: 'read' }, () => null);
  // @ts-expect-error access is 'read' | 'write'
  iso.broker.define('a.d', { access: 'admin', shared: true }, () => null);
  // @ts-expect-error unknown define option
  iso.broker.define('a.e', { access: 'read', shared: true, cache: true }, () => null);

  const ops: string[] = iso.broker.resource('notes', {
    db: dbAdapters.sqlite(db),
    owner: 'owner_id',
    columns: { title: s.string({ max: 200 }), text: s.string({ max: 5000 }).optional() },
    encrypted: ['text'],
    list: { limit: 50, orderBy: 'title', desc: true },
  });
  // @ts-expect-error owner column is required
  iso.broker.resource('x', { db: dbAdapters.sqlite(db), columns: { a: s.string() } });
  // @ts-expect-error unknown resource op
  iso.broker.resource('y', { db: dbAdapters.sqlite(db), owner: 'o', columns: { a: s.string() }, ops: ['search'] });

  sink(ops, iso.broker.describe('notes.get')?.scope, iso.broker.names(), iso.broker.accessOf('notes.list'), iso.broker.has('x'), iso.broker.hasVault);

  const pool = iso.pool({ module: new URL('./handlers.js', import.meta.url), size: 1, unsafeLocal: true });
  const cells = iso.cells({ module: './handlers.js', shards: 4, quarantineShards: 2 });
  const w = iso.wasm({ source: new URL('./handlers.wasm.js', import.meta.url), memoryLimitMb: 32 });
  expectType<Equal<typeof pool, SandboxPool>>();
  expectType<Equal<typeof cells, CellPool>>();
  expectType<Equal<typeof w, WasmPool>>();
  sink(pool.stats.idle, cells.stats.suspects, pool.tier, w.tier);
  // @ts-expect-error unknown pool option
  iso.pool({ module: './h.js', sizes: 2 });
  iso.wasm({ source: './h.js', unsafeLocal: true }); // like the other pools, in production without remote
  // @ts-expect-error unknown wasm option
  iso.wasm({ source: './h.js', unsafeLocl: true });
  // @ts-expect-error cell pools require a module
  iso.cells({ shards: 2 });

  const md = iso.transformer({ module: './render.js' });
  const proc = iso.transformer({ tier: 'process', module: './render.js', size: 1 });
  expectType<Equal<typeof md.pool, CellPool>>();
  expectType<Equal<typeof proc.pool, SandboxPool>>();
  sink(await md.run('renderMarkdown', '# hi'));
  const wt = iso.transformer({ source: './render.wasm.js' });
  expectType<Equal<typeof wt.pool, WasmPool>>();
  // @ts-expect-error a wasm transformer takes source, not module
  iso.transformer({ tier: 'wasm', module: './x.js' });

  const app = createApp({ authenticate: () => ({ id: 'u1' }), env: 'development' });
  app.get('/notes', { isolate: { pool: w, handler: 'listNotes', ops: ['notes.list'] } });
  app.post('/notes/:id', { body: { title: s.string() }, isolate: { pool, handler: 'save', ops: ['notes.create'], session: (ctx) => `${ctx.user.id}:${ctx.params.id}` } });
  app.post('/feed', { isolate: { pool: cells, handler: 'feed', ops: [], fresh: true } });
  // @ts-expect-error isolated routes take no local handler
  app.get('/n', { isolate: { pool, handler: 'h', ops: [] } }, () => null);
  // @ts-expect-error isolated routes cannot be public
  app.get('/o', { public: true, isolate: { pool, handler: 'h', ops: [] } });
  // @ts-expect-error fresh and session cannot be combined
  app.post('/p', { isolate: { pool, handler: 'h', ops: [], fresh: true, session: () => 's' } });
  // @ts-expect-error unknown isolate option
  app.post('/q', { isolate: { pool, handler: 'h', ops: [], tier: 'cell' } });

  const handlers = {
    listNotes: (ctx: SandboxContext) => ctx.broker.call('notes.list'),
  };
  sink(handlers);

  const issuer = new CapabilityIssuer({ mode: 'hmac' });
  const verifier = new CapabilityVerifier(() => issuer.verificationKeys(), { mode: 'hmac' });
  const token = issuer.issue({ sub: 'u1', sid: 's1', ops: ['a.b'], aud: 'data-broker' });
  const broker = new Broker({ verifier });
  try {
    await broker.call(token, 'a.b', {}, { expectSid: 's1' });
  } catch (e) {
    if (e instanceof BrokerError) sink(e.reason, e.status);
    if (e instanceof CapabilityError) sink(e.reason);
  }
  sink(ENGINE_SHA256);
  const host = await startSandboxHost({ socketPath: '/run/sb.sock', appDir: '/app', launcher: false, maxChildren: 64 });
  host.close();
  // @ts-expect-error launcher is an absolute path or false
  startSandboxHost({ socketPath: '/s', appDir: '/a', launcher: true });

  // testing helpers
  const alice = asUser(iso, 'alice');
  sink(await alice.call('notes.create', { title: 'hi' }));
  const r1 = await checkCrossUser(iso, { resource: 'notes', sample: { title: 'private' } });
  const r2 = await checkCrossUser(iso, {
    seed: async (owner, marker) => (await owner.call('notes.create', { title: marker })) as { id: string },
    attempts: [{ op: 'notes.get', args: (seeded) => ({ id: seeded.id }) }],
    verify: async () => true,
  });
  sink(r1.ok, r2.problems);
  // @ts-expect-error session must be a string
  asUser(iso, 'bob', { session: 1 });

  await iso.close();
}

// ───────────────────────── vault ─────────────────────────

async function vaults() {
  const store = memoryKeyStore();
  const sealing = generateSealingKeyPair();
  const signing = generateSigningKeyPair();
  expectType<Equal<typeof sealing.publicKey, `lpk1.${string}`>>();

  const local = createVault({
    keys: [{ id: 'k2', key: generateVaultKey() }, { id: 'k1', key: Buffer.alloc(32) }],
    indexKey: generateVaultKey(),
    fields: { 'users.email': { index: true, normalize: (v) => v.trim(), pad: 32 }, 'notes.text': null },
    writeOnly: { recipients: { r1: sealing.publicKey }, fields: { 'payments.card': { recipient: 'r1', pad: 64 } } },
    signing: { id: 's1', key: signing.signingKey },
    store,
    cache: { max: 100, ttlMs: 1000 },
    onEvent: (e) => {
      if (e.type === 'vault_key_rewrapped') sink(e.from);
    },
    env: 'production',
    unsafeLocal: true,
  });
  const alice = local.for('alice');
  const sealed: string = await alice.seal('payments.card', 'row1', { number: '4242' });
  const none: null = await alice.seal('notes.text', 1, null);
  const opened: unknown = await alice.open('notes.text', 'row1', sealed);
  sink(none, opened, await local.index('users.email', 'A@x.io'));
  await local.forget('alice');
  await local.rewrap('bob');
  await local.close();

  const remote = createVault({ remote: { socketPath: '/run/lootless/keyd.sock', token: generateVaultKey(), timeoutMs: 2000 }, store });
  sink(remote instanceof Vault);

  // @ts-expect-error key material belongs to the key server when remote is used
  createVault({ remote: { socketPath: '/s', token: 't' }, keys: [{ id: 'k', key: 'x' }], store });
  // @ts-expect-error local vaults must declare fields
  createVault({ keys: [{ id: 'k', key: 'x' }], store });
  // @ts-expect-error local write-only fields need a signing key
  createVault({ keys: [{ id: 'k', key: 'x' }], fields: {}, store, writeOnly: { recipients: { r1: sealing.publicKey }, fields: { 'p.c': { recipient: 'r1' } } } });
  // @ts-expect-error a store is required
  createVault({ keys: [{ id: 'k', key: 'x' }], fields: {} });
  // @ts-expect-error unknown normalizer
  createVault({ keys: [{ id: 'k', key: 'x' }], fields: { 'a.b': { normalize: 'upper' } }, store });
  // @ts-expect-error unknown field option
  createVault({ keys: [{ id: 'k', key: 'x' }], fields: { 'a.b': { unique: true } }, store });

  const keyd = await startKeyServer({
    socketPath: '/run/lootless/keyd.sock',
    token: generateVaultKey(),
    keys: [{ id: 'k1', key: generateVaultKey() }],
    fields: { 'notes.text': {} },
    limits: { usersPerMinute: 100 },
    signing: { id: 's1', key: signing.signingKey },
    writeOnlyFields: ['payments.card'],
    maxConnections: 8,
    onEvent: (e) => sink(e.type),
  });
  await keyd.close();
  // @ts-expect-error unknown limits key
  startKeyServer({ socketPath: '/s', token: 't', keys: [], fields: {}, limits: { perMinute: 1 } });

  const reader = createSealedReader({
    keys: { r1: sealing.privateKey },
    verifyKeys: { s1: signing.verifyKey },
    distrust: [{ from: new Date('2026-01-01'), to: Date.now() }],
  });
  const card: unknown = reader.open('payments.card', 'row1', 'alice', sealed);
  sink(card, reader.open('payments.card', 'row1', 'alice', null));
  // @ts-expect-error write-only values cannot be read without the key server's verify keys
  createSealedReader({ keys: { r1: sealing.privateKey } });
  // @ts-expect-error unknown reader option
  createSealedReader({ keys: { r1: sealing.privateKey }, verifyKeys: { s1: signing.verifyKey }, verify: false });

  try {
    await alice.open('notes.text', 'row1', 'lv1.bad');
  } catch (e) {
    if (e instanceof VaultError && e.reason === 'open_failed') sink(e.status);
  }
}

// ───────────────────────── shield / cluster ─────────────────────────

async function shield() {
  const sh = createShield({
    upstream: 'http://127.0.0.1:3001',
    allowedHosts: ['example.com'],
    trustProxy: true,
    rateLimit: false,
    limits: { body: 1 << 20, jsonDepth: 32 },
    allowedOrigins: ['https://app.example.com'],
    paths: { allowSemicolon: true },
    headers: { frameOptions: 'SAMEORIGIN', csp: "default-src 'self'", referrerPolicy: false },
    cookies: { sameSite: 'Strict' },
    timeouts: { upstream: 10_000 },
    onEvent: (e) => sink(e.type, e.ip),
  });
  sink(sh instanceof Shield, new Shield({ upstream: { socketPath: '/run/app.sock' } }));
  const server = await sh.listen(8080, '0.0.0.0');
  server.close();
  // @ts-expect-error upstream is required
  createShield({ allowedHosts: ['a'] });
  // @ts-expect-error the CSP goes under headers.csp
  createShield({ upstream: 'http://127.0.0.1:1', csp: "default-src 'self'" });
  // @ts-expect-error frameOptions is 'DENY' | 'SAMEORIGIN' | false
  createShield({ upstream: 'http://127.0.0.1:1', headers: { frameOptions: 'ALLOW' } });
  // @ts-expect-error cookies.sameSite cannot be 'None'
  createShield({ upstream: 'http://127.0.0.1:1', cookies: { sameSite: 'None' } });

  await serveCluster(async () => createApp({ env: 'development' }).listen(3000), { workers: 2, maxRestartsPerMinute: 5 });
  // @ts-expect-error unknown cluster option
  serveCluster(() => null, { worker: 2 });
}

sink(schemas, templates, app, isolation, vaults, shield);

// ctx.authenticate(): the app's user type on public routes too
{
  const app = createApp({ env: 'development', authenticate: () => ({ id: 1, name: 'alice' }) });
  app.get('/', { public: true }, async (ctx) => {
    const user = await ctx.authenticate();
    const name: string | undefined = user?.name;
    // @ts-expect-error  null until checked
    const id: number = user.id;
    return { name, id };
  });
}

// isolated routes need a user with an id
{
  const named = createApp({ env: 'development', authenticate: () => 'alice' as string | null });
  const iso = createIsolation({ env: 'development' });
  const pool = iso.wasm({ source: new URL('file:///h.js') });
  // @ts-expect-error  the user has no id
  named.get('/x', { isolate: { pool, handler: 'h', ops: [] } });
  const big = createApp({ env: 'development', authenticate: () => ({ id: 1n }) as { id: bigint } | null });
  big.get('/x', { isolate: { pool, handler: 'h', ops: [] } });
  const mongo = createApp({ env: 'development', authenticate: () => ({ id: { toHexString: () => '507f' } }) as { id: { toHexString(): string } } | null });
  mongo.get('/x', { isolate: { pool, handler: 'h', ops: [] } });
  const tenant = createApp({ env: 'development', authenticate: () => ({ id: { tenant: 1 } }) as { id: { tenant: number } } | null });
  // @ts-expect-error  an id that would read the same for every user
  tenant.get('/x', { isolate: { pool, handler: 'h', ops: [] } });
}

// lockdown
import { lockdown, lockdownStatus, type LockdownStatus } from 'lootless';
const locked: LockdownStatus = lockdown({ mode: 'report', strict: true, allowModules: ['vm'] });
const maybe: LockdownStatus | null = lockdownStatus();
createApp({ lockdown: { strict: true, allowCodeGeneration: true } });
createApp({ lockdown: false });
// @ts-expect-error unknown exception
createApp({ lockdown: { allowEverything: true } });
void locked; void maybe;

// egress
import { guardEgress, egressStatus } from 'lootless';
createApp({ egress: { allow: ['api.example.com', '10.0.0.0/8', 'db.internal:5432'] } });
createApp({ egress: false });
// @ts-expect-error unknown option
createApp({ egress: { deny: [] } });
const eg = egressStatus();
void eg; void guardEgress;

// wasm transformer
const tw = createIsolation({ env: 'test' }).transformer({ source: new URL('./render.wasm.js', import.meta.url) });
const twPool: WasmPool = tw.pool;
void twPool;

// secrets
createApp({ secrets: { values: ['a-long-webhook-secret', Buffer.from('x')], env: false } });
createApp({ secrets: false });
// @ts-expect-error values must be strings or Buffers
createApp({ secrets: { values: [1] } });

// lootless/templates
import { createTemplates, USER_HTML } from 'lootless/templates';
const sealedViews = createTemplates({ engine: 'ejs', views: './views', timeoutMs: 500 });
const sealedHtml: Promise<string> = sealedViews.render('page', { title: 'x' });
void sealedHtml;
const userTemplates = createTemplates({ limits: { steps: 10_000, outputBytes: 65_536 } });
void userTemplates.renderString('{{ name | upcase }}', { name: 'a' });
void userTemplates.renderString('<p>x</p>', {}, { html: { tags: { ...USER_HTML.tags, p: ['class'] } } });
createTemplates({ html: 'any' });
// @ts-expect-error: not a list of tags
createTemplates({ html: 'none' });
// @ts-expect-error: not an engine
createTemplates({ engine: 'jade' });

// configuration errors list every problem with its fix
try {
  createApp({});
} catch (e) {
  if (e instanceof ConfigError) {
    const fixes: (string | undefined)[] = e.problems.map((p) => p.fix);
    const code: 'ERR_LOOTLESS_CONFIG' = e.code;
    void fixes;
    void code;
  }
}

// Rate-limit stores: a shared one (async), the default one, and what is not a store
import { MemoryStore, type RateLimitStore } from 'lootless';
const shared: RateLimitStore = {
  async increment(key: string, windowMs: number) {
    return { count: key.length, resetMs: windowMs };
  },
};
createApp({ rateLimit: { max: 100, store: shared, storeTimeoutMs: 50 } });
createApp({ rateLimit: { store: new MemoryStore({ maxKeys: 1000 }) } });
createShield({ upstream: 'http://127.0.0.1:3000', allowedHosts: ['example.com'], rateLimit: { store: shared } });
// @ts-expect-error a store counts: increment returns { count, resetMs }
createApp({ rateLimit: { store: { increment: () => 1 } } });

// Shield's route schemas: s.*, JSON, and what is neither
import { s as shieldSchemas } from 'lootless/shield';
createShield({
  upstream: 'http://127.0.0.1:3000',
  allowedHosts: ['example.com'],
  routesMode: 'report',
  onlyDeclared: true,
  routes: {
    'POST /api/users/:id': { params: { id: shieldSchemas.uuid() }, body: { name: s.string({ max: 100 }), tags: { type: 'array', items: { type: 'string' }, optional: true } } },
    'POST /upload': { body: 'any' },
  },
});
// @ts-expect-error an unknown type
createShield({ upstream: 'http://127.0.0.1:3000', routes: { 'GET /': { query: { a: { type: 'text' } } } } });
