// Regression tests for the P0 defects reproduced in §6 of the research report (reports/web-framework-vulnerabilities-2023-2026.md).
// Each test notes a real CVE of the same class as the defect.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp, html, sql } from '../src/index.js';
import { SECRET, HOST, silent } from './helpers.js';

// ── P0 #25: html context bypass (Hono, Svelte CVE-2025-15265 / CVE-2026-27121 class) ──

test('interpolation in attribute-name position inside a tag is rejected', () => {
  const x = 'onmouseover=alert(1)';
  assert.throws(() => html`<div ${x}>`, /tag or attribute names/);
  assert.throws(() => html`<div class="a" ${x}>`, /tag or attribute names/);
  assert.throws(() => html`<${'img'} src=x>`, /tag or attribute names/);
  assert.throws(() => html`<div data-${'x'}="1">`, /tag or attribute names/);
});

test('cannot assemble javascript: from multiple interpolations in a URL attribute', () => {
  assert.throws(() => html`<a href="${''}${'javascript:alert(1)'}">x</a>`, /only one interpolation/);
  assert.throws(() => html`<a href="${'java'}${'script:alert(1)'}">x</a>`, /only one interpolation/);
});

test('URL attribute: dangerous static prefix + interpolation is also blocked', () => {
  assert.throws(() => html`<a href="java${'script:alert(1)'}">x</a>`, /unsafe URL/);
  // a safe fixed prefix determines the scheme, so it is allowed as is
  assert.equal(html`<a href="/u/${'javascript:x'}">x</a>`.toString(), '<a href="/u/javascript:x">x</a>');
  assert.equal(html`<a href="https://ex.com/${'a b'}">x</a>`.toString(), '<a href="https://ex.com/a b">x</a>');
  // without a prefix, dangerous values are replaced with '#' (the common case of user-supplied links)
  assert.equal(html`<a href="${'javascript:alert(1)'}">x</a>`.toString(), '<a href="#">x</a>');
  assert.equal(html`<a href='${' javascript:x'}'>x</a>`.toString(), `<a href='#'>x</a>`);
  // URL attributes are recognized regardless of case or quote style
  assert.equal(html`<form ACTION="${'javascript:x'}"></form>`.toString(), '<form ACTION="#"></form>');
  assert.equal(html`<object data="${'javascript:x'}"></object>`.toString(), '<object data="#"></object>');
});

test('no interpolation in style / srcdoc / srcset / on* attributes', () => {
  assert.throws(() => html`<div style="color: ${'red'}">`, /"style"/);
  assert.throws(() => html`<iframe srcdoc="${'<script>x</script>'}">`, /"srcdoc"/);
  assert.throws(() => html`<img srcset="${'a.png'}">`, /"srcset"/);
  assert.throws(() => html`<div ONCLICK="${'x'}">`, /event handler/);
});

test('no interpolation in comments and declarations, no unquoted attributes', () => {
  assert.throws(() => html`<!-- ${'x'} -->`, /comments/);
  assert.throws(() => html`<div title=${'x'}>`, /quoted/);
  assert.throws(() => html`<div title=a${'x'}>`, /quoted/);
});

test('normal contexts work as usual (text, ordinary attributes, between tags)', () => {
  assert.equal(html`<p class="${'a"b'}">${'<i>'}</p>`.toString(), '<p class="a&quot;b">&lt;i&gt;</p>');
  assert.equal(html`<input value='${"x'y"}'>`.toString(), "<input value='x&#39;y'>");
  assert.equal(html`a < b ${'c'}`.toString(), 'a < b c');
  assert.equal(html`<br/>${'x'}<hr>`.toString(), '<br/>x<hr>');
  // SafeHtml inside an attribute value is escaped again
  assert.equal(html`<p title="${html`<b>`}"></p>`.toString(), '<p title="&lt;b&gt;"></p>');
});

test('script/style body detection: after closing, case, attribute position', () => {
  assert.throws(() => html`<SCRIPT>${'x'}</SCRIPT>`, /inside <script>/);
  assert.throws(() => html`<script type="module">let a = 1; ${'x'}</script>`, /inside <script>/);
  assert.equal(html`<script nonce="${'n'}" src="/a.js"></script>${'ok'}`.toString(), '<script nonce="n" src="/a.js"></script>ok');
});

// ── P0 #11: sql structure injection (Django CVE-2025-64459 class) ──

test('sql: object/array/undefined bindings rejected', () => {
  assert.throws(() => sql`SELECT * FROM t WHERE ${{ id: 1 }}`, /cannot be bound/);
  assert.throws(() => sql`SELECT * FROM t WHERE id = ${[1, 2]}`, /use sql.in/);
  assert.throws(() => sql`SELECT * FROM t WHERE id = ${undefined}`, /null explicitly/);
  assert.throws(() => sql`SELECT ${NaN}`, /non-finite/);
  assert.throws(() => sql`SELECT * FROM t WHERE id IN ${sql.in([{ a: 1 }])}`, /cannot be bound/);
  const ok = sql`SELECT ${'a'}, ${1}, ${2n}, ${true}, ${null}, ${new Date(0)}, ${Buffer.from('x')}`;
  assert.equal(ok.values.length, 7);
});

test('sql.ident allowlist', () => {
  assert.equal(sql`ORDER BY ${sql.ident('title', ['title', 'created_at'])}`.text, 'ORDER BY "title"');
  assert.throws(() => sql.ident('password', ['title', 'created_at']), /allow-list/);
});

// ── P0 #16: numeric limit fail-open (body-parser CVE-2026-12590 class) ──

test('invalid limit values and sub-option typos fail at startup', () => {
  const base = { secret: SECRET, allowedHosts: [HOST], logger: silent, env: 'production' };
  for (const limits of [{ body: 'abc' }, { body: -1 }, { body: 0 }, { body: 1.5 }, { body: Infinity }, { params: null }]) {
    assert.throws(() => createApp({ ...base, limits }), /positive integer/, JSON.stringify(limits));
  }
  assert.throws(() => createApp({ ...base, limits: { bodyTypo: 10 } }), /unknown option "limits.bodyTypo"/);
  assert.throws(() => createApp({ ...base, rateLimit: { max: 'five' } }), /positive integer/);
  assert.throws(() => createApp({ ...base, rateLimit: { maks: 5 } }), /unknown option "rateLimit.maks"/);
  assert.throws(() => createApp({ ...base, rateLimit: true }), /options object or false/);

  const app = createApp(base);
  assert.throws(() => app.post('/x', { public: true, bodyLimit: '1mb' }, () => 1), /positive integer/);
  assert.throws(() => app.get('/x', { public: true, rateLimit: { max: NaN } }, () => 1), /positive integer/);
  assert.throws(() => app.get('/x', { allow: 'admin' }, () => 1), /must be a function|private by default/);
});
