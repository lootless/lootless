// A deliberately vulnerable app for test/lockdown.test.js: every route hands attacker input to a classic RCE step.
// Run as its own process (lockdown cannot be undone): node lockdown-app.js on|off|default|report (on: strict)
// Prints the port on stdout once listening.
import { createApp, s } from '../../src/index.js';

const mode = process.argv[2];
const app = createApp({
  env: mode === 'report' ? 'development' : 'production',
  secret: 'x'.repeat(48),
  allowedHosts: ['app.test'],
  logger: { info() {}, warn: (line) => process.stderr.write(`${line}\n`), error() {} },
  rateLimit: false,
  ...(mode === 'off' ? { lockdown: false } : mode === 'default' ? {} : { lockdown: { strict: true } }),
});

const code = { code: s.string({ max: 4000 }) };
const run = (f) => async (ctx) => {
  const value = await f(ctx);
  return { value: value === undefined ? null : String(value) };
};

// Template injection / "calculator" endpoints: a string becomes code
app.get('/function', { public: true, query: code }, run((ctx) => new Function(ctx.query.code)()));
app.get('/eval', { public: true, query: code }, run((ctx) => eval(ctx.query.code)));
app.get('/indirect-eval', { public: true, query: code }, run((ctx) => (0, eval)(ctx.query.code)));
// Gadget chain from any object to the Function constructor (as in deserialization and RSC-style exploits)
app.get('/constructor-chain', { public: true, query: code }, run((ctx) => ({}).constructor.constructor(ctx.query.code)()));
app.get('/async-function', { public: true, query: code }, run((ctx) => (async () => {}).constructor(ctx.query.code)()));

// Prototype pollution: a naive deep merge of attacker JSON, and a check that reads an inherited flag
function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === 'object') merge((target[key] ??= {}), source[key]);
    else target[key] = source[key];
  }
  return target;
}
app.post('/settings', { public: true, csrf: false, body: { data: s.string({ max: 4000 }) } }, run((ctx) => {
  merge({}, JSON.parse(ctx.body.data));
  return 'saved';
}));
app.get('/am-i-admin', { public: true }, run(() => ({}).isAdmin === true));

// Loading what the app never needed: modules and code from URLs, native bindings, the debugger
app.get('/import', { public: true, query: { spec: s.string({ max: 4000 }) } }, run(async (ctx) => Object.keys(await import(ctx.query.spec)).length));
app.get('/builtin', { public: true, query: { name: s.string({ max: 100 }) } }, run((ctx) => typeof process.getBuiltinModule(ctx.query.name)));
app.get('/binding', { public: true }, run(() => typeof process.binding('spawn_sync')));
app.get('/inspector', { public: true }, run(() => {
  if (process.platform === 'win32') return process._debugProcess(process.pid);
  return process.kill(process.pid, 'SIGUSR1');
}));

const server = await app.listen(0);
process.stdout.write(`${server.address().port}\n`);
