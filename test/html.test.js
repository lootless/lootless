import { test } from 'node:test';
import assert from 'node:assert/strict';
import { html, unsafeRaw, safeUrl, jsonScript } from '../src/index.js';
import { SafeHtml } from '../src/html.js';

test('보간값은 자동 이스케이프된다', () => {
  const out = html`<p>${'<script>alert(1)</script>'}</p>`.toString();
  assert.equal(out, '<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>');
});

test('속성 탈출 시도도 이스케이프된다', () => {
  const out = html`<a title="${'" onmouseover="x'}">a</a>`.toString();
  assert.ok(!out.includes('" onmouseover'));
});

test('href/src 의 javascript: URL 은 무력화된다', () => {
  for (const evil of ['javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'java\tscript:alert(1)', 'data:text/html,x', 'vbscript:x']) {
    assert.equal(html`<a href="${evil}">x</a>`.toString(), '<a href="#">x</a>', evil);
  }
  assert.equal(html`<a href="${'/ok?a=1&b=2'}">x</a>`.toString(), '<a href="/ok?a=1&amp;b=2">x</a>');
  assert.equal(safeUrl('https://example.com'), 'https://example.com');
});

test('위험한 문맥에서의 보간은 거부된다', () => {
  assert.throws(() => html`<script>var x = ${'1'}</script>`, /inside <script>/);
  assert.throws(() => html`<style>${'x'}</style>`, /inside <style>/);
  assert.throws(() => html`<button onclick="${'x'}">`, /event handler/);
  assert.throws(() => html`<div class=${'x'}>`, /quoted/);
  assert.throws(() => html`<p>${{ a: 1 }}</p>`, /plain object/);
  assert.throws(() => html`<p>${Promise.resolve(1)}</p>`, /Promise/);
});

test('script/style 여는 태그의 속성(nonce)에는 보간 허용', () => {
  assert.equal(html`<script nonce="${'abc'}">go()</script>`.toString(), '<script nonce="abc">go()</script>');
  assert.equal(html`<style nonce="${'abc'}"></style>`.toString(), '<style nonce="abc"></style>');
  assert.throws(() => html`<script nonce="${'a'}">var x = ${'1'}</script>`, /inside <script>/);
});

test('닫힌 script 이후에는 정상 보간', () => {
  assert.equal(html`<script></script><p>${'a'}</p>`.toString(), '<script></script><p>a</p>');
});

test('중첩 템플릿과 배열은 이중 이스케이프되지 않는다', () => {
  const items = ['<b>', 'c'].map((x) => html`<li>${x}</li>`);
  assert.equal(html`<ul>${items}</ul>`.toString(), '<ul><li>&lt;b&gt;</li><li>c</li></ul>');
});

test('일반 함수 호출과 SafeHtml 직접 생성은 막힌다', () => {
  assert.throws(() => html('<p>x</p>'), /tagged template/);
  assert.throws(() => new SafeHtml(null, '<x>'), /cannot be constructed/);
  assert.equal(unsafeRaw('<b>x</b>').toString(), '<b>x</b>');
});

test('jsonScript 는 </script> 탈출을 막는다', () => {
  const out = jsonScript('data', { x: '</script><script>alert(1)</script>' }).toString();
  assert.equal(out.match(/<\/script>/g).length, 1);
});
