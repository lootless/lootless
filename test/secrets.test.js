// Secrets (src/secrets.js): responses that contain one of the app's secrets are not sent, and logs have them redacted.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { secretScanner, redactingLogger } from '../src/secrets.js';
import { s } from '../src/index.js';
import { start } from './helpers.js';

const KEY = 'sk_live_51HxYzAbCdEfGhIjKlMnOp';

describe('[secrets] scanner', () => {
  const scanner = secretScanner({ secrets: [{ name: 'api key', value: KEY }], fromEnv: false });

  test('finds a secret raw, URL- and JSON-escaped, hex, and base64 at any byte offset inside a larger blob', () => {
    assert.equal(scanner.find(`config: ${KEY}`), 'api key');
    assert.equal(scanner.find(JSON.stringify({ k: KEY })), 'api key');
    assert.equal(scanner.find(Buffer.from(KEY).toString('hex')), 'api key');
    for (const prefix of ['', 'a', 'ab', 'abc']) {
      assert.equal(scanner.find(Buffer.from(`${prefix}{"STRIPE":"${KEY}","x":1}`).toString('base64')), 'api key', `offset ${prefix.length}`);
      assert.equal(scanner.find(Buffer.from(`${prefix}${KEY}!`).toString('base64url')), 'api key', `base64url offset ${prefix.length}`);
    }
    assert.equal(scanner.find('nothing to see here, just a long and ordinary response'), null);
  });

  test('a secret with characters that need escaping is found in JSON and URLs', () => {
    const odd = secretScanner({ secrets: [{ name: 'odd', value: 'p@ss"word/with?chars' }], fromEnv: false });
    assert.equal(odd.find(JSON.stringify({ v: 'p@ss"word/with?chars' })), 'odd');
    assert.equal(odd.find(`https://x.test/?q=${encodeURIComponent('p@ss"word/with?chars')}`), 'odd');
  });

  test('environment: names that hold secrets, long values, and the password inside URLs; not paths or short values', () => {
    const env = {
      DATABASE_URL: 'postgres://app:s3cretPassw0rd@db.internal:5432/app',
      STRIPE_API_KEY: KEY,
      SHORT_TOKEN: 'abc123',
      PWD: '/home/app/very/long/working/directory',
      SSH_AUTH_SOCK: '/tmp/ssh-XXXXXXXXXX/agent.12345',
      HOME: '/home/app/somewhere/long/enough',
    };
    const fromEnv = secretScanner({ env });
    assert.deepEqual(fromEnv.names.sort(), ['env DATABASE_URL', 'env DATABASE_URL (password)', 'env STRIPE_API_KEY'].sort());
    assert.equal(fromEnv.find('error: password authentication failed for s3cretPassw0rd'), 'env DATABASE_URL (password)');
    assert.equal(fromEnv.find('cwd /home/app/very/long/working/directory'), null);
  });

  test('redaction replaces every form; a redacting logger cleans strings and errors', () => {
    assert.equal(scanner.redact(`a ${KEY} b ${KEY}`), 'a [redacted] b [redacted]');
    const lines = [];
    const log = redactingLogger({ error: (...a) => lines.push(a), warn: (...a) => lines.push(a) }, scanner);
    log.error('failed', new Error(`token ${KEY} rejected`));
    assert.equal(lines[0][0], 'failed');
    assert.equal(lines[0][1].message, 'token [redacted] rejected');
    assert.doesNotMatch(lines[0][1].stack, new RegExp(KEY));
  });
});

describe('[secrets] in an app', () => {
  const routes = (app) => {
    app.get('/leak', { public: true }, () => ({ config: { apiKey: KEY } }));
    app.get('/leak-b64', { public: true }, () => ({ blob: Buffer.from(`x{"k":"${KEY}"}`).toString('base64') }));
    app.get('/ok', { public: true }, (ctx) => {
      ctx.cookies.set('a', '1');
      return { ok: true };
    });
    app.get('/throws', { public: true }, () => {
      throw new Error(`upstream rejected ${KEY}`);
    });
    app.get('/own', { public: true, query: { k: s.string() } }, () => ({ k: 'x'.repeat(48) }));
  };

  test('production: a response with a secret becomes a 500 and is reported; logs are redacted', async () => {
    const events = [];
    const logs = [];
    const t = await start(routes, {
      rateLimit: false,
      secrets: { values: [KEY] },
      onSecurityEvent: (e) => events.push(e),
      logger: { info() {}, warn() {}, error: (...a) => logs.push(a.map(String).join(' ')) },
    });
    try {
      const leak = await t.request('GET', '/leak');
      assert.equal(leak.status, 500);
      assert.doesNotMatch(leak.text, new RegExp(KEY));
      assert.equal((await t.request('GET', '/leak-b64')).status, 500);
      assert.deepEqual(events.filter((e) => e.type === 'secret_leak').map((e) => [e.secret, e.url]), [['secrets.values[0]', '/leak'], ['secrets.values[0]', '/leak-b64']]);
      const ok = await t.request('GET', '/ok');
      assert.equal(ok.status, 200);
      assert.ok(ok.headers['set-cookie']);
      assert.equal((await t.request('GET', '/throws')).status, 500);
      assert.match(logs.join('\n'), /upstream rejected \[redacted\]/);
      assert.doesNotMatch(logs.join('\n'), new RegExp(KEY));
      // the app's own key (helpers use 'x' * 48) is a secret too
      assert.equal((await t.request('GET', '/own?k=1')).status, 500);
    } finally {
      await t.close();
    }
  });

  test('development reports instead; test and secrets: false do nothing', async () => {
    const warns = [];
    // egress and lockdown are process-wide and already enforced by the app above: off here
    const dev = await start(routes, { env: 'development', rateLimit: false, egress: false, lockdown: false, secrets: { values: [KEY] }, logger: { info() {}, warn: (l) => warns.push(String(l)), error() {} } });
    try {
      assert.equal((await dev.request('GET', '/leak')).status, 200);
      assert.match(warns.join('\n'), /secrets \(report mode\): a response contained secrets\.values\[0\]/);
    } finally {
      await dev.close();
    }
    for (const opts of [{ env: 'test', secrets: { values: [KEY] } }, { secrets: false }]) {
      const t = await start(routes, { rateLimit: false, egress: false, lockdown: false, ...opts });
      try {
        const r = await t.request('GET', '/leak');
        assert.equal(r.status, 200, JSON.stringify(opts) + r.text);
      } finally {
        await t.close();
      }
    }
  });

  test('options are validated', async () => {
    const { createApp } = await import('../src/index.js');
    const base = { env: 'production', secret: 'x'.repeat(48), allowedHosts: ['a.test'] };
    assert.throws(() => createApp({ ...base, secrets: 'yes' }), /secrets must be/);
    assert.throws(() => createApp({ ...base, secrets: { values: [1] } }), /values/);
    assert.throws(() => createApp({ ...base, secrets: { extra: true } }), /unknown/i);
  });
});
