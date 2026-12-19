// Configuration errors list every problem at once, each with a fix (src/errors.js). Strict defaults used to cost one
// restart per missing setting: the secret, then allowedHosts, then each private route.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createApp } from '../src/index.js';
import { ConfigError, didYouMean } from '../src/errors.js';
import { loadPolicy } from '../src/policy.js';
import { createIsolation } from '../src/isolation/index.js';

const SECRET = 'x'.repeat(48);
const silent = { warn() {}, error() {}, info() {}, log() {} };

const thrown = (fn) => {
  try {
    fn();
  } catch (e) {
    return e;
  }
  assert.fail('expected a ConfigError');
};

const withoutNodeEnv = (fn) => {
  const saved = process.env.NODE_ENV;
  delete process.env.NODE_ENV;
  try {
    return fn();
  } finally {
    if (saved !== undefined) process.env.NODE_ENV = saved;
  }
};

describe('[config] createApp', () => {
  test('an app with three problems gets one error naming all three, each with a fix', () => {
    const e = withoutNodeEnv(() => thrown(() => createApp({ logger: silent, cspmode: 'enforce' })));
    assert.ok(e instanceof ConfigError);
    assert.equal(e.code, 'ERR_LOOTLESS_CONFIG');
    assert.equal(e.problems.length, 3, e.message);
    assert.match(e.message, /createApp: 3 problems/);
    const [typo, secret, hosts] = e.problems;
    assert.match(typo.message, /unknown app option "cspmode"/);
    assert.equal(typo.fix, 'did you mean "cspMode"?');
    assert.match(secret.message, /`secret` is required outside development/);
    assert.match(secret.fix, /secret: process\.env\.APP_SECRET/);
    assert.match(secret.fix, /randomBytes\(48\)/);
    assert.match(hosts.message, /`allowedHosts` is required/);
    assert.match(hosts.fix, /allowedHosts: \['example\.com'\]/);
    // NODE_ENV was never set: the likely cause on a developer's machine is named
    assert.match(secret.fix, /NODE_ENV=development/);
    assert.match(hosts.fix, /NODE_ENV=development/);
  });

  test('the development hint is left out when the environment was chosen', () => {
    const e = thrown(() => createApp({ logger: silent, env: 'production' }));
    assert.equal(e.problems.length, 2);
    assert.doesNotMatch(e.message, /NODE_ENV=development/);
  });

  test('one problem keeps the plain message, with its fix below', () => {
    const e = thrown(() => createApp({ logger: silent, env: 'production', secret: SECRET, allowedHosts: ['example.com'], cspMode: 'off' }));
    assert.equal(e.problems.length, 1);
    assert.match(e.message, /^\[lootless\] cspMode must be 'enforce' or 'report-only'\n {2}fix: cspMode: 'enforce'$/);
  });

  test('problems inside nested options are collected too', () => {
    const e = thrown(() =>
      createApp({ logger: silent, env: 'production', secret: 'short', allowedHosts: 'example.com', limits: { body: -1 }, rateLimit: { max: 0 }, lockdown: { strictt: true } }),
    );
    const messages = e.problems.map((p) => p.message).join('\n');
    assert.match(messages, /at least 32 bytes/);
    assert.match(messages, /allowedHosts` must be an array/);
    assert.match(messages, /limits\.body must be a positive integer/);
    assert.match(messages, /rateLimit\.max must be a positive integer/);
    assert.match(messages, /unknown option "lockdown\.strictt"/);
    assert.equal(e.problems.length, 5, messages);
  });

  test('a valid app is unaffected', () => {
    assert.doesNotThrow(() => createApp({ logger: silent, env: 'production', secret: SECRET, allowedHosts: ['example.com'] }));
  });
});

describe('[config] routes', () => {
  const app = () => createApp({ logger: silent, env: 'development' });

  test('a route lists all of its problems, and the private-route fix names the route', () => {
    const e = thrown(() => app().get('/report', { pulbic: true, csrf: true }, () => {}));
    assert.equal(e.problems.length, 3, e.message);
    const [typo, priv, csrf] = e.problems;
    assert.equal(typo.fix, 'did you mean "public"?');
    assert.match(csrf.message, /"csrf" can only be set to false/);
    assert.match(priv.message, /GET \/report is private/);
    assert.match(priv.fix, /app\.route\('GET', '\/report', \{ public: true \}, handler\)/);
    assert.match(priv.fix, /authenticate: async \(ctx\)/);
  });

  test('upload and schema problems are reported with the others', () => {
    const e = thrown(() => app().get('/u', { public: true, upload: { types: ['exe'] }, body: { a: 1 } }, () => {}));
    const messages = e.problems.map((p) => p.message).join('\n');
    assert.match(messages, /cannot have a body schema/);
    assert.match(messages, /uploads need POST\/PUT\/PATCH/);
  });
});

describe('[config] the policy file', () => {
  test('every problem in the file is listed, not only the first', () => {
    const dir = realpathSync.native(mkdtempSync(path.join(tmpdir(), 'lootless-config-')));
    try {
      writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
      writeFileSync(path.join(dir, 'package-lock.json'), '{}');
      mkdirSync(path.join(dir, 'data'));
      const file = path.join(dir, 'lootless.policy.json');
      writeFileSync(
        file,
        JSON.stringify({
          version: 2,
          allow: {
            write: [{ path: '.', reason: 'everything' }, { path: './data' }],
            addons: [{ package: 'bcrypt', reason: 'password hashing' }, { package: 'Not A Name', reason: 'native code' }],
            wroker: { reason: 'reports' },
          },
        }),
      );
      const e = thrown(() => loadPolicy(file));
      assert.equal(e.name, 'PolicyError');
      const messages = e.problems.map((p) => p.message);
      assert.deepEqual(
        messages.map((m) => m.replace(/:.*/s, '')),
        ['version', 'allow', 'allow.write[0]', 'allow.write[1]', 'allow.addons[1]'],
        e.message,
      );
      assert.match(messages[1], /unknown key "wroker"/);
      assert.equal(e.problems[1].fix, 'did you mean "worker"?');
      assert.match(messages[2], /holds the app's code/);
      assert.match(messages[3], /needs a "reason"/);
      assert.match(e.message, /^\[lootless\] lootless\.policy\.json: 5 problems/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('[config] sandbox pools', () => {
  test('a pool lists its problems, with the ways to run sandboxes in production', () => {
    const iso = createIsolation({ env: 'production' });
    const e = thrown(() => iso.pool({ module: new URL('./fixtures/handlers.js', import.meta.url), timeotMs: 100, size: -1 }));
    const messages = e.problems.map((p) => p.message).join('\n');
    assert.equal(e.problems[0].fix, 'did you mean "timeoutMs"?');
    assert.match(messages, /local isolation is not a security boundary in production/);
    assert.match(messages, /pool\.size must be a non-negative integer/);
    const local = e.problems.find((p) => /security boundary/.test(p.message));
    assert.match(local.fix, /remote: /);
    assert.match(local.fix, /iso\.wasm\(\{ source \}\)/);
  });
});

test('[config] didYouMean: case and small typos, nothing for unrelated names', () => {
  assert.equal(didYouMean('allowedhosts', ['allowedHosts', 'secret']), 'allowedHosts');
  assert.equal(didYouMean('secrte', ['allowedHosts', 'secret']), 'secret');
  assert.equal(didYouMean('database', ['allowedHosts', 'secret']), undefined);
});
