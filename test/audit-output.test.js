// What the app sends and logs.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { html } from '../src/html.js';
import { secretScanner, redactingLogger } from '../src/secrets.js';
import { createApp } from '../src/index.js';
import { parseTemplate, renderTemplate } from '../src/user-templates.js';

const JS = 'javascript:alert(1)';

describe('[audit] html', () => {
  test('an attribute after "/" is the attribute browsers read', () => {
    assert.equal(String(html`<a download /href="${JS}">k</a>`), '<a download /href="#">k</a>');
    assert.throws(() => html`<img hidden /onerror="${'x'}">`, /event handler/);
    assert.throws(() => html`<p hidden / style="${'x'}">`, /forbidden/);
  });

  test('no value after markup in <title> or <textarea>, which is markup to a browser inside svg', () => {
    assert.throws(() => html`<svg><title><img src="x" onerror="${'x'}"></title></svg>`, /markup inside <title>/);
    assert.throws(() => html`<svg><title><img src=${'x'}></title></svg>`, /markup inside <title>/);
    assert.throws(() => html`<svg><title><${'x'}></title></svg>`, /markup inside <title>/);
    assert.equal(String(html`<svg><title>${'a<b'}: 1 < 2</title><path d="${'M0 0'}"/></svg>`), '<svg><title>a&lt;b: 1 < 2</title><path d="M0 0"/></svg>');
    assert.equal(String(html`<title>${'a'}</title><textarea>${'b'}</textarea><p title="${'c'}">`), '<title>a</title><textarea>b</textarea><p title="c">');
  });

  test('SVG animations cannot write a link', () => {
    for (const make of [(v) => html`<animate attributeName="href" values="${v}"/>`, (v) => html`<set attributeName="href" to="${v}"/>`, (v) => html`<animateTransform by="${v}"/>`]) {
      for (const v of [JS, `#;${JS}`, 'java\nscript:alert(1)']) assert.throws(() => make(v), /animation/);
    }
    assert.throws(() => html`<set attributeName="${'href'}" to="#"/>`, /attributeName/);
    assert.equal(String(html`<animate attributeName="r" from="${1}" to="${2.5}" values="${'1;2'}"/>`), '<animate attributeName="r" from="1" to="2.5" values="1;2"/>');
    assert.equal(String(html`<p to="${'a:b'}">`), '<p to="a:b">');
  });

  test('a template that ends inside a tag, a comment, or a script is refused', () => {
    for (const make of [() => html`<a href="`, () => html`<a `, () => html`<!-- `, () => html`<script>`, () => html`<title>`, () => html`<a href="${'x'}" `, () => html`<`]) assert.throws(make, /ends inside/);
    assert.equal(String(html`<ul>`) + String(html`</ul>`), '<ul></ul>');
  });

  test('no character references where the scheme and host of a URL are decided', () => {
    for (const make of [(v) => html`<a href="&#32;${v}">k</a>`, (v) => html`<a href="&#47;${v}">k</a>`, (v) => html`<a href="${v}&colon;alert(1)">k</a>`, (v) => html`<a href="java&#x73;cript${v}">k</a>`]) assert.throws(() => make('x'), /character references/);
    assert.throws(() => html`<set to="${'javascript'}&colon;alert(1)"/>`, /character reference/);
    assert.throws(() => html`<set to="${'javascript'}:alert(1)"/>`, /forbidden/);
    assert.equal(String(html`<a href="/s?a=1&amp;q=${'x'}">k</a><a href="/s?a=1&b=${'y'}&copy=1#&#49;">k</a><a href="${'/z'}?a&amp;b">k</a>`), '<a href="/s?a=1&amp;q=x">k</a><a href="/s?a=1&b=y&copy=1#&#49;">k</a><a href="/z?a&amp;b">k</a>');
  });

  test('"/" before a value stays a path of this site', () => {
    for (const [v, want] of [['/evil.test/a.js', '/%2Fevil.test/a.js'], ['\\evil.test', '/%5Cevil.test'], ['\t/evil.test', '/%2Fevil.test'], ['\n\r\\e', '/%5Ce'], ['a/b', '/a/b'], ['?q=//x', '/?q=//x']]) {
      assert.equal(String(html`<a href="/${v}">k</a>`), `<a href="${want}">k</a>`);
      assert.equal(new URL(want, 'https://app.test/').host, 'app.test');
    }
    assert.equal(String(html`<a href="/a/${'/b'}">k</a><a href="${'//cdn.test/x'}">k</a>`), '<a href="/a//b">k</a><a href="//cdn.test/x">k</a>');
  });
});

describe('[audit] secrets', () => {
  test('the password of a URL is found as it is written there, decoded, and encoded again', () => {
    for (const [url, seen] of [
      ['postgres://app:Sup3rSecret%21Passw0rd@db/x', ['Sup3rSecret%21Passw0rd', 'Sup3rSecret!Passw0rd']],
      ['postgres://app:Sup3rSecret%2fPassw0rd@db/x', ['Sup3rSecret%2fPassw0rd', 'Sup3rSecret%2FPassw0rd', 'Sup3rSecret/Passw0rd']],
      ['postgres://app:Sup3r%Secret-Passw0rd@db/x', ['Sup3r%Secret-Passw0rd']],
    ]) {
      const scanner = secretScanner({ env: { DATABASE_URL: url } });
      assert.equal(scanner.redact(`connecting to ${url}`).includes('Passw0rd'), false, url);
      for (const s of seen) assert.equal(scanner.find(`a ${s} b`)?.name, 'env DATABASE_URL (password)', s);
    }
  });

  test('the password of a URL that new URL() does not take', () => {
    for (const url of ['mongodb://app:Sup3rSecretPassw0rd@db1:27017,db2:27017/app?x=a@b', 'postgres://u:Sup3rSecretPassw0rd@/app?host=/run', 'postgres://u:Sup3r/Secret#Passw0rd@db/x']) {
      const password = url.slice(url.indexOf(':', 11) + 1, url.indexOf('@'));
      const scanner = secretScanner({ env: { DATABASE_URL: url } });
      assert.equal(scanner.redact(`login failed: ${password}.`), 'login failed: [redacted].', url);
    }
  });

  test('a password put into a URL', () => {
    const value = 'abcdefgh/ijkl+mnop=qrst';
    const url = new URL('postgres://u@db/x');
    url.password = value;
    assert.equal(secretScanner({ env: { DB_PASSWORD: value } }).find(`connecting to ${url}`)?.name, 'env DB_PASSWORD');
  });

  test('other encodings of a secret', () => {
    const value = `a "b" c'd\`e+f/9`;
    const scanner = secretScanner({ secrets: [{ name: 'x', value }], fromEnv: false });
    const json = JSON.stringify({ value });
    for (const text of [new URLSearchParams({ value }).toString(), JSON.stringify({ json }), encodeURIComponent(value).toLowerCase(), value.replaceAll('"', '&#34;').replaceAll("'", '&#39;')]) {
      assert.equal(scanner.find(text)?.name, 'x', text);
    }
  });

  test('keys of logged objects and Headers are redacted; a value too short to look for is an error', () => {
    const token = 'a-long-secret-token-value';
    const lines = [];
    const logger = redactingLogger({ error: (...a) => lines.push(a) }, secretScanner({ secrets: [{ name: 't', value: token }], fromEnv: false }));
    logger.error(Object.assign(new Error('x'), { [`k ${token}`]: 1 }));
    assert.deepEqual(Object.keys(lines.pop()[0]), ['k [redacted]']);
    logger.error({ [token]: 1, h: { [`Bearer ${token}`]: 1 } }, new Headers({ authorization: `Bearer ${token}`, accept: '*/*' }));
    assert.deepEqual(lines, [[{ '[redacted]': 1, h: { 'Bearer [redacted]': 1 } }, { accept: '*/*', authorization: 'Bearer [redacted]' }]]);
    assert.throws(() => createApp({ env: 'test', secret: 'x'.repeat(40), secrets: { values: ['long enough', 'short'] } }), /secrets\.values\[1\] is shorter than 8/);
  });
});

test('[audit] user templates: replace costs steps for what it makes', () => {
  const data = { s: 'x'.repeat(200_000) };
  const render = (source) => renderTemplate(parseTemplate(source, {}), data, {});
  assert.throws(() => render('{{ s | replace: "", "" }}'), /steps/);
  assert.throws(() => render(`{{ s${' | replace: "x", "x"'.repeat(5)} }}`), /steps/);
  assert.equal(render('{{ "a-b-c" | replace: "-", "" | replace: "", "." }}'), '.a.b.c.');
});

test('[audit] a value cannot complete a character reference that the template began in a URL', () => {
  assert.throws(() => html`<a href="/&${'#47;evil.example'}">x</a>`, /character references/);
  assert.throws(() => html`<a href="/&#${'47;evil.example'}">x</a>`, /character references/);
  assert.match(String(html`<a href="/a?b=1&${'c'}=2">x</a>`), /b=1&c=2/);
  assert.match(String(html`<a href="/a&amp;${'c'}">x</a>`), /a&amp;c/);
});
