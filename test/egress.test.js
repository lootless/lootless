// Egress (src/egress.js): outbound connections from the main process are checked where they connect, after DNS. Each
// scenario runs in its own process (the guard is process-wide). A local HTTP server stands in for an internal service;
// the metadata address is never actually reached: refusals happen before any packet is sent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import { createApp } from '../src/index.js';

const EGRESS = JSON.stringify(new URL('../src/egress.js', import.meta.url).href);

/** Run a scenario: `policy` for guardEgress, `body` an async function body with helpers in scope; returns its result */
function scenario(policy, body) {
  const script = `
    import http from 'node:http';
    import net from 'node:net';
    import { guardEgress } from ${EGRESS};
    const server = http.createServer((q, r) => r.end('internal data')).listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
    const port = server.address().port;
    const logs = [];
    guardEgress({ ...${JSON.stringify(policy)}, log: (l) => logs.push(l) });
    const code = (e) => e?.cause?.code ?? e?.code ?? String(e);
    const viaFetch = (url) => fetch(url, { signal: AbortSignal.timeout(1500) }).then((r) => r.text(), code);
    // http.request with a lookup that answers like an attacker's DNS would
    const viaDns = (host, answer, all) => new Promise((resolve) => {
      const lookup = (h, o, cb) => (o.all ? cb(null, [{ address: answer, family: answer.includes(':') ? 6 : 4 }]) : cb(null, answer, answer.includes(':') ? 6 : 4));
      http.get({ host, port, path: '/', lookup, agent: false, family: all ? 0 : 4, autoSelectFamily: Boolean(all), timeout: 1500 }, (res) => { // agent: false: a pooled socket would skip the connection being tested
        let t = '';
        res.on('data', (c) => (t += c));
        res.on('end', () => resolve(t));
      }).on('error', (e) => resolve(code(e))).on('timeout', function () { this.destroy(new Error('timeout')); });
    });
    // a direct connection: refused by the guard (ERR_LOOTLESS_EGRESS) or let through (anything else; given up after 500ms)
    const viaNet = (host, p) => new Promise((resolve) => {
      const s = net.connect({ host, port: p });
      const t = setTimeout(() => { s.destroy(); resolve('let through'); }, 500);
      s.on('error', (e) => { clearTimeout(t); resolve(code(e)); }).on('connect', () => { clearTimeout(t); s.destroy(); resolve('let through'); });
    });
    const out = await (async () => { ${body} })();
    server.close();
    console.log(JSON.stringify({ out, logs }));
    process.exit(0);`;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'] });
    let text = '';
    let err = '';
    child.stdout.on('data', (c) => { text += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (c) => (c === 0 ? resolve(JSON.parse(text)) : reject(new Error(`exit ${c}: ${err}`))));
  });
}

test('[egress] default: metadata and link-local addresses are refused in every spelling; the rest is allowed', async () => {
  const { out } = await scenario({}, `return {
    metadata: await viaFetch('http://169.254.169.254/latest/meta-data/'),
    decimal: await viaFetch('http://2852039166/'),
    mappedDotted: await viaFetch('http://[::ffff:169.254.169.254]/'),
    mappedHex: await viaFetch('http://[::ffff:a9fe:a9fe]/'),
    nat64: await viaFetch('http://[64:ff9b::a9fe:a9fe]/'),
    alibaba: await viaFetch('http://100.100.100.200/'),
    linkLocal6: await viaFetch('http://[fe80::1]/'),
    internal: await viaFetch('http://127.0.0.1:' + port + '/'),
    localhostName: await viaFetch('http://localhost:' + port + '/'),
  }`);
  for (const k of ['metadata', 'decimal', 'mappedDotted', 'mappedHex', 'nat64', 'alibaba', 'linkLocal6']) assert.equal(out[k], 'ERR_LOOTLESS_EGRESS', k);
  assert.equal(out.internal, 'internal data');
  assert.equal(out.localhostName, 'internal data');
});

test('[egress] the resolved address is checked, not the name (DNS rebinding), including with happy eyeballs', async () => {
  const { out } = await scenario({}, `return {
    rebound: await viaDns('innocent.example', '169.254.169.254', false),
    reboundAll: await viaDns('innocent.example', '169.254.169.254', true),
    reboundMapped: await viaDns('innocent.example', '::ffff:169.254.169.254', true),
    ok: await viaDns('innocent.example', '127.0.0.1', false),
  }`);
  assert.equal(out.rebound, 'ERR_LOOTLESS_EGRESS');
  assert.equal(out.reboundAll, 'ERR_LOOTLESS_EGRESS');
  assert.equal(out.reboundMapped, 'ERR_LOOTLESS_EGRESS');
  assert.equal(out.ok, 'internal data');
});

test('[egress] allow list: only listed names, wildcards, IPs, ranges, and ports', async () => {
  const { out } = await scenario({ allow: ['*.example.test', '10.0.0.0/8', 'db.internal:5432', 'exact.test'] }, `return {
    wildcard: await viaDns('api.example.test', '127.0.0.1', false),
    exact: await viaDns('exact.test', '127.0.0.1', false),
    apex: await viaDns('example.test', '127.0.0.1', false),
    unlisted: await viaDns('evil.test', '127.0.0.1', false),
    literal: await viaFetch('http://127.0.0.1:' + port + '/'),
    namedButMetadata: await viaDns('api.example.test', '169.254.169.254', false),
    wrongPort: await viaDns('db.internal', '127.0.0.1', false),
  }`);
  // a *.domain entry does not reach loopback or private addresses (whoever controls the subdomain chooses where it
  // resolves); a name the owner listed exactly does
  assert.equal(out.wildcard, 'ERR_LOOTLESS_EGRESS');
  assert.equal(out.exact, 'internal data');
  assert.equal(out.apex, 'ERR_LOOTLESS_EGRESS', '*.example.test does not cover example.test');
  assert.equal(out.unlisted, 'ERR_LOOTLESS_EGRESS');
  assert.equal(out.literal, 'ERR_LOOTLESS_EGRESS');
  assert.equal(out.namedButMetadata, 'ERR_LOOTLESS_EGRESS', 'a listed name that resolves to metadata is still refused');
  assert.equal(out.wrongPort, 'ERR_LOOTLESS_EGRESS');
});

test('[egress] naming an address overrides the metadata rule; ranges admit resolved names', async () => {
  const { out } = await scenario({ allow: ['127.0.0.0/8', '169.254.169.254:80'] }, `return {
    range: await viaDns('anything.test', '127.0.0.1', false),
    metadataNamed: await viaNet('169.254.169.254', 80),
  }`);
  assert.equal(out.range, 'internal data');
  assert.notEqual(out.metadataNamed, 'ERR_LOOTLESS_EGRESS', 'allowed: fails, if at all, with a network error');
});

test('[egress] sockets by path are not network egress; agents keep their options object untouched', async () => {
  const { out } = await scenario({ allow: [] }, `
    const sock = process.platform === 'win32' ? '\\\\\\\\.\\\\pipe\\\\lootless-egress-' + process.pid : '/tmp/lootless-egress-' + process.pid + '.sock';
    const ipc = net.createServer((s) => s.end('ipc')).listen(sock);
    await new Promise((r) => ipc.once('listening', r));
    const viaPath = await new Promise((resolve) => net.connect(sock).on('data', (d) => resolve(String(d))).on('error', (e) => resolve(code(e))));
    ipc.close();
    const options = { host: '127.0.0.1', port };
    for (let i = 0; i < 20; i++) await new Promise((r) => net.connect(options).on('error', r).on('connect', r));
    return { viaPath, untouched: options.lookup === undefined };`);
  assert.equal(out.viaPath, 'ipc');
  assert.equal(out.untouched, true);
});

test('[egress] report mode connects and logs', async () => {
  const { out, logs } = await scenario({ mode: 'report', allow: ['nothing.test'] }, `return await viaFetch('http://127.0.0.1:' + port + '/')`);
  assert.equal(out, 'internal data');
  assert.match(logs.join('\n'), /egress \(report mode\): a connection to 127\.0\.0\.1:\d+ would be refused in enforce mode: not on egress\.allow/);
});

test('[egress] allow entries are validated', async () => {
  const { guardEgress } = await import('../src/egress.js');
  for (const bad of [['http://x.test'], ['10.0.0.0/33'], ['x.test:99999'], 'x.test', [''], ['a b']]) assert.throws(() => guardEgress({ allow: bad }), /egress/, JSON.stringify(bad));
  assert.throws(() => createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'], egress: { allowed: [] } }), /unknown/i);
  assert.throws(() => createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'], egress: 'on' }), /egress must be/);
});

test('[egress] an app in production refuses metadata by default and reports the request that tried', async () => {
  const script = `
    import http from 'node:http';
    import { createApp } from ${JSON.stringify(new URL('../src/index.js', import.meta.url).href)};
    const events = [];
    const app = createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'], logger: { info() {}, warn() {} }, onSecurityEvent: (e) => events.push(e) });
    app.get('/preview', { public: true, query: { url: (await import(${JSON.stringify(new URL('../src/index.js', import.meta.url).href)})).s.string() } }, async (ctx) => {
      try { return { body: await (await fetch(ctx.query.url)).text() }; } catch (e) { return { error: e.cause?.code }; }
    });
    const s = await app.listen(0);
    const body = await new Promise((res) => http.get({ port: s.address().port, path: '/preview?url=' + encodeURIComponent('http://169.254.169.254/latest/meta-data/iam/'), headers: { host: 'a.test' } }, (r) => { let t = ''; r.on('data', (c) => (t += c)); r.on('end', () => res(JSON.parse(t))); }));
    s.close();
    console.log(JSON.stringify({ body, events: events.filter((e) => e.type === 'egress_refused') }));
    process.exit(0);`;
  const out = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'] });
    let text = '';
    let err = '';
    child.stdout.on('data', (c) => { text += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (c) => (c === 0 ? resolve(JSON.parse(text)) : reject(new Error(err))));
  });
  assert.deepEqual(out.body, { error: 'ERR_LOOTLESS_EGRESS' });
  assert.equal(out.events.length, 1);
  assert.equal(out.events[0].url, '/preview?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2Fiam%2F');
  assert.equal(out.events[0].address, '169.254.169.254');
});

void http;

test('[egress] numeric host names the system resolver accepts are checked on the address they resolve to', async () => {
  const { out } = await scenario({}, `return await new Promise((resolve) => {
    http.get({ host: '2852039166', port: 80, path: '/', agent: false, timeout: 3000 }, (r) => { r.resume(); resolve('reached'); })
      .on('error', (e) => resolve(code(e))).on('timeout', function () { this.destroy(new Error('timeout')); });
  })`);
  // glibc resolves 2852039166 to 169.254.169.254 (refused after lookup); Windows does not resolve it at all
  if (process.platform === 'linux') assert.equal(out, 'ERR_LOOTLESS_EGRESS');
  else assert.ok(['ERR_LOOTLESS_EGRESS', 'ENOTFOUND', 'EAI_AGAIN', 'EAI_NONAME'].includes(out), out);
});

// Regressions from an internal audit (2026-12-19) of egress.
test('[egress] audit: string ports, wide ranges, and more metadata forms are refused', async () => {
  const { out } = await scenario({ allow: ['0.0.0.0/0', '::/0'] }, `
    const viaSocket = (...args) => new Promise((resolve) => {
      const s = new net.Socket();
      s.on('error', (e) => resolve(code(e))).on('connect', () => { s.destroy(); resolve('connected'); });
      s.connect(...args);
    });
    return {
      hexPort: await viaSocket('0x50', '169.254.169.254'),
      spacePort: await viaSocket(' 80', '169.254.169.254'),
      wideRange: await viaFetch('http://169.254.169.254/'),
      eksV6: await viaFetch('http://[fd00:ec2::23]/'),
      wireServer: await viaFetch('http://168.63.129.16/'),
      nat64Other: await viaFetch('http://[64:ff9b::a9fe:1]/'),
      nat64Local: await viaFetch('http://[64:ff9b:1::a9fe:a9fe]/'),
      compatible: await viaFetch('http://[::a9fe:a9fe]/'),
      sixToFour: await viaFetch('http://[2002:a9fe:a9fe::]/'),
      stillAllowed: await viaFetch('http://127.0.0.1:' + port + '/'),
    };`);
  for (const k of ['hexPort', 'spacePort', 'wideRange', 'eksV6', 'wireServer', 'nat64Other', 'nat64Local', 'compatible', 'sixToFour']) assert.equal(out[k], 'ERR_LOOTLESS_EGRESS', k);
  assert.equal(out.stillAllowed, 'internal data', 'a wide range still allows ordinary addresses');
});

test('[egress] audit: allowMetadata keeps the default policy (cloud SDKs that take credentials from the instance)', async () => {
  const def = await scenario({ allowMetadata: true }, `return {
    metadata: await viaNet('169.254.169.254', 80),
    internal: await viaFetch('http://127.0.0.1:' + port + '/'),
  }`);
  assert.notEqual(def.out.metadata, 'ERR_LOOTLESS_EGRESS');
  assert.equal(def.out.internal, 'internal data', 'everything else stays allowed: allowMetadata is not an allow list');
  const strict = await scenario({ allowMetadata: true, allow: ['api.example.test'] }, `return {
    metadata: await viaNet('169.254.169.254', 80),
    internal: await viaFetch('http://127.0.0.1:' + port + '/'),
  }`);
  assert.notEqual(strict.out.metadata, 'ERR_LOOTLESS_EGRESS');
  assert.equal(strict.out.internal, 'ERR_LOOTLESS_EGRESS');
});

test('[egress] audit: a prefix left empty is refused instead of meaning /0', async () => {
  const { guardEgress } = await import('../src/egress.js');
  assert.throws(() => guardEgress({ allow: ['10.0.0.0/'] }), /bad prefix/);
  assert.throws(() => guardEgress({ allow: ['10.0.0.0/ 8'] }), /bad prefix/);
  assert.throws(() => guardEgress({ allowMetadata: 'yes' }), /allowMetadata/);
});

test('[egress] audit: with two apps in one process, a refusal goes to the app whose request made it', async () => {
  const INDEX = JSON.stringify(new URL('../src/index.js', import.meta.url).href);
  const script = `
    import http from 'node:http';
    import { createApp } from ${INDEX};
    const make = (name, events) => {
      const app = createApp({ env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'], logger: { info() {}, warn() {} }, onSecurityEvent: (e) => e.type === 'egress_refused' && events.push(name) });
      app.get('/go', { public: true }, async () => { try { await fetch('http://169.254.169.254/'); } catch {} return { ok: true }; });
      return app;
    };
    const first = [];
    const second = [];
    const s1 = await make('first', first).listen(0);
    const s2 = await make('second', second).listen(0);
    await new Promise((res) => http.get({ port: s2.address().port, path: '/go', headers: { host: 'a.test' } }, (r) => { r.resume(); r.on('end', res); }));
    s1.close(); s2.close();
    console.log(JSON.stringify({ first, second }));
    process.exit(0);`;
  const out = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'pipe'] });
    let text = '';
    let err = '';
    child.stdout.on('data', (c) => { text += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.on('exit', (c) => (c === 0 ? resolve(JSON.parse(text)) : reject(new Error(err))));
  });
  assert.deepEqual(out, { first: [], second: ['second'] });
});

test('[egress] audit (0.10.0): a *.domain entry refuses private IPv4 inside IPv6 spellings and the other non-public ranges', async () => {
  const answers = {
    nat64: '64:ff9b::a00:5',
    nat64Loopback: '64:ff9b::7f00:1',
    compatible: '::7f00:1',
    siit: '::ffff:0:a00:5',
    sixToFour: '2002:a00:5::',
    teredo: '2001:0:4136:e378:8000:63bf:f5ff:fffa',
    benchmark: '198.18.0.1',
    siteLocal: 'fec0::1',
    multicast: '224.0.0.1',
    broadcast: '255.255.255.255',
  };
  const { out } = await scenario({ allow: ['*.example.test'] }, `const r = {};
    for (const [k, a] of Object.entries(${JSON.stringify(answers)})) r[k] = await viaDns('api.example.test', a, true);
    return r;`);
  for (const k of Object.keys(answers)) assert.equal(out[k], 'ERR_LOOTLESS_EGRESS', k);
});
