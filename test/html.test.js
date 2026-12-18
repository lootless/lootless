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
