import { test } from 'node:test';
import assert from 'node:assert/strict';
import { html, unsafeRaw, safeUrl, jsonScript } from '../src/index.js';
import { SafeHtml } from '../src/html.js';

test('interpolated values are auto-escaped', () => {
  const out = html`<p>${'<script>alert(1)</script>'}</p>`.toString();
  assert.equal(out, '<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>');
});

test('attribute escape attempts are escaped too', () => {
  const out = html`<a title="${'" onmouseover="x'}">a</a>`.toString();
  assert.ok(!out.includes('" onmouseover'));
});

test('javascript: URLs in href/src are neutralized', () => {
  for (const evil of ['javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'java\tscript:alert(1)', 'data:text/html,x', 'vbscript:x']) {
    assert.equal(html`<a href="${evil}">x</a>`.toString(), '<a href="#">x</a>', evil);
  }
  assert.equal(html`<a href="${'/ok?a=1&b=2'}">x</a>`.toString(), '<a href="/ok?a=1&amp;b=2">x</a>');
  assert.equal(safeUrl('https://example.com'), 'https://example.com');
});

test('interpolation in dangerous contexts is rejected', () => {
  assert.throws(() => html`<script>var x = ${'1'}</script>`, /inside <script>/);
  assert.throws(() => html`<style>${'x'}</style>`, /inside <style>/);
  assert.throws(() => html`<button onclick="${'x'}">`, /event handler/);
  assert.throws(() => html`<div class=${'x'}>`, /quoted/);
  assert.throws(() => html`<p>${{ a: 1 }}</p>`, /plain object/);
  assert.throws(() => html`<p>${Promise.resolve(1)}</p>`, /Promise/);
});

test('interpolation allowed in attributes (nonce) of script/style opening tags', () => {
  assert.equal(html`<script nonce="${'abc'}">go()</script>`.toString(), '<script nonce="abc">go()</script>');
  assert.equal(html`<style nonce="${'abc'}"></style>`.toString(), '<style nonce="abc"></style>');
  assert.throws(() => html`<script nonce="${'a'}">var x = ${'1'}</script>`, /inside <script>/);
});

test('normal interpolation after a closed script', () => {
  assert.equal(html`<script></script><p>${'a'}</p>`.toString(), '<script></script><p>a</p>');
});

test('nested templates and arrays are not double-escaped', () => {
  const items = ['<b>', 'c'].map((x) => html`<li>${x}</li>`);
  assert.equal(html`<ul>${items}</ul>`.toString(), '<ul><li>&lt;b&gt;</li><li>c</li></ul>');
});

test('plain function calls and direct SafeHtml construction are blocked', () => {
  assert.throws(() => html('<p>x</p>'), /tagged template/);
  assert.throws(() => new SafeHtml(null, '<x>'), /cannot be constructed/);
  assert.equal(unsafeRaw('<b>x</b>').toString(), '<b>x</b>');
});

test('jsonScript prevents </script> escape', () => {
  const out = jsonScript('data', { x: '</script><script>alert(1)</script>' }).toString();
  assert.equal(out.match(/<\/script>/g).length, 1);
});

// Found by an internal audit (2026-12-18). Each template below parses differently in browsers than the old tokenizer assumed.
test('SafeHtml inside an array is escaped again in attribute values', () => {
  const name = ' onmouseover=alert(document.domain) x=';
  const tags = [html`<a href="/u/${name}">tag</a>`];
  const out = html`<div title="${tags}">x</div>`.toString();
  assert.ok(!out.includes('<a '), out);
  assert.match(out, /^<div title="&lt;a href=&quot;\/u\/ onmouseover=alert\(document\.domain\) x=&quot;&gt;tag&lt;\/a&gt;">x<\/div>$/);
});

test('tokenizer follows browsers: end tags with quoted attributes, --!> comments, raw text and RCDATA elements', () => {
  const v = 'alert(1)';
  const tpl = (parts) => Object.assign([...parts], { raw: [...parts] }); // a template strings array built at runtime
  // browsers tokenize attributes inside end tags, so the hole below is an unquoted onerror
  assert.throws(() => html`</p x="><img alt="><img src=x onerror=${v}>">`, /quoted|end tags/);
  // browsers end comments at --!>, so the hole below is inside <script>
  assert.throws(() => html`<!-- a --!><script>/* --> */ var v = ${v};</script>`, /<script>/);
  // abrupt comment ends <!--> and <!--->
  assert.throws(() => html`<!--><script>${v}</script>`, /<script>/);
  assert.throws(() => html`<!---><script>${v}</script>`, /<script>/);
  // </scriptx does not end a script
  assert.throws(() => html`<script></scriptx>${v}</script>`, /<script>/);
  // raw text elements: markup inside is not markup, so a hole there is rejected
  for (const tag of ['noscript', 'xmp', 'iframe', 'noembed', 'noframes']) {
    assert.throws(() => html(tpl([`<${tag}><p title="</${tag}><img src=x onerror=`, `>"></${tag}>`]), v), new RegExp(`quoted|<${tag}>`), tag);
  }
  assert.throws(() => html(tpl(['<plaintext></plaintext><b>', '</b>']), v), /<plaintext>/);
  // holes inside end tags
  assert.throws(() => html`</div ${v}>`, /end tags/);
  // RCDATA takes escaped text, and markup inside it is not parsed
  assert.equal(html`<textarea>${'</textarea><script>'}</textarea>`.toString(), '<textarea>&lt;/textarea&gt;&lt;script&gt;</textarea>');
  assert.equal(html`<title>${'a<b'}</title><p>${'c'}</p>`.toString(), '<title>a&lt;b</title><p>c</p>');
  assert.throws(() => html`<title><a href="</title><img src=x onerror=${v}>"></title>`, /quoted/);
  // ordinary templates keep working
  assert.equal(html`<!-- note --><p class="${'x'}">${'y'}</p></p >`.toString(), '<!-- note --><p class="x">y</p></p >');
});
