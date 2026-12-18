// 조사 보고서(reports/최근 웹 프레임워크 취약점 사례.md) §6에서 재현된 P0 결함의 회귀 테스트.
// 각 테스트는 해당 결함과 같은 클래스의 실제 CVE를 주석으로 남긴다.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp, html, sql } from '../src/index.js';
import { SECRET, HOST, silent } from './helpers.js';

// ── P0 #25: html 문맥 우회 (Hono, Svelte CVE-2025-15265 / CVE-2026-27121 클래스) ──

test('태그 안 속성 이름 위치 보간은 거부된다', () => {
  const x = 'onmouseover=alert(1)';
  assert.throws(() => html`<div ${x}>`, /tag or attribute names/);
  assert.throws(() => html`<div class="a" ${x}>`, /tag or attribute names/);
  assert.throws(() => html`<${'img'} src=x>`, /tag or attribute names/);
  assert.throws(() => html`<div data-${'x'}="1">`, /tag or attribute names/);
});

test('URL 속성 안의 다중 보간으로 javascript: 를 조립할 수 없다', () => {
  assert.throws(() => html`<a href="${''}${'javascript:alert(1)'}">x</a>`, /only one interpolation/);
  assert.throws(() => html`<a href="${'java'}${'script:alert(1)'}">x</a>`, /only one interpolation/);
});

test('URL 속성: 위험한 정적 접두사 + 보간 조합도 차단', () => {
  assert.throws(() => html`<a href="java${'script:alert(1)'}">x</a>`, /unsafe URL/);
  // 안전한 고정 접두사는 스킴을 결정하므로 그대로 허용
  assert.equal(html`<a href="/u/${'javascript:x'}">x</a>`.toString(), '<a href="/u/javascript:x">x</a>');
  assert.equal(html`<a href="https://ex.com/${'a b'}">x</a>`.toString(), '<a href="https://ex.com/a b">x</a>');
  // 접두사가 없으면 위험한 값은 '#'으로 대체 (사용자 입력 링크의 일반적 경우)
  assert.equal(html`<a href="${'javascript:alert(1)'}">x</a>`.toString(), '<a href="#">x</a>');
  assert.equal(html`<a href='${' javascript:x'}'>x</a>`.toString(), `<a href='#'>x</a>`);
  // 대소문자, 따옴표 종류와 무관하게 URL 속성 인식
  assert.equal(html`<form ACTION="${'javascript:x'}"></form>`.toString(), '<form ACTION="#"></form>');
  assert.equal(html`<object data="${'javascript:x'}"></object>`.toString(), '<object data="#"></object>');
});

test('style / srcdoc / srcset / on* 속성 보간 금지', () => {
  assert.throws(() => html`<div style="color: ${'red'}">`, /"style"/);
  assert.throws(() => html`<iframe srcdoc="${'<script>x</script>'}">`, /"srcdoc"/);
  assert.throws(() => html`<img srcset="${'a.png'}">`, /"srcset"/);
  assert.throws(() => html`<div ONCLICK="${'x'}">`, /event handler/);
});

test('주석과 선언 안 보간 금지, 비인용 속성 금지', () => {
  assert.throws(() => html`<!-- ${'x'} -->`, /comments/);
  assert.throws(() => html`<div title=${'x'}>`, /quoted/);
  assert.throws(() => html`<div title=a${'x'}>`, /quoted/);
});

test('정상 문맥은 그대로 동작 (텍스트, 일반 속성, 태그 사이)', () => {
  assert.equal(html`<p class="${'a"b'}">${'<i>'}</p>`.toString(), '<p class="a&quot;b">&lt;i&gt;</p>');
  assert.equal(html`<input value='${"x'y"}'>`.toString(), "<input value='x&#39;y'>");
  assert.equal(html`a < b ${'c'}`.toString(), 'a < b c');
  assert.equal(html`<br/>${'x'}<hr>`.toString(), '<br/>x<hr>');
  // 속성값 안의 SafeHtml도 다시 이스케이프
  assert.equal(html`<p title="${html`<b>`}"></p>`.toString(), '<p title="&lt;b&gt;"></p>');
});

test('script/style 본문 판정: 닫힌 뒤, 대소문자, 속성 위치', () => {
  assert.throws(() => html`<SCRIPT>${'x'}</SCRIPT>`, /inside <script>/);
  assert.throws(() => html`<script type="module">let a = 1; ${'x'}</script>`, /inside <script>/);
  assert.equal(html`<script nonce="${'n'}" src="/a.js"></script>${'ok'}`.toString(), '<script nonce="n" src="/a.js"></script>ok');
});

// ── P0 #11: sql 구조 주입 (Django CVE-2025-64459 클래스) ──

test('sql: 객체·배열·undefined 바인딩 거부', () => {
  assert.throws(() => sql`SELECT * FROM t WHERE ${{ id: 1 }}`, /cannot be bound/);
  assert.throws(() => sql`SELECT * FROM t WHERE id = ${[1, 2]}`, /use sql.in/);
  assert.throws(() => sql`SELECT * FROM t WHERE id = ${undefined}`, /null explicitly/);
  assert.throws(() => sql`SELECT ${NaN}`, /non-finite/);
  assert.throws(() => sql`SELECT * FROM t WHERE id IN ${sql.in([{ a: 1 }])}`, /cannot be bound/);
  const ok = sql`SELECT ${'a'}, ${1}, ${2n}, ${true}, ${null}, ${new Date(0)}, ${Buffer.from('x')}`;
  assert.equal(ok.values.length, 7);
});

test('sql.ident 허용 목록', () => {
  assert.equal(sql`ORDER BY ${sql.ident('title', ['title', 'created_at'])}`.text, 'ORDER BY "title"');
  assert.throws(() => sql.ident('password', ['title', 'created_at']), /allow-list/);
});

// ── P0 #16: 숫자 한도 fail-open (body-parser CVE-2026-12590 클래스) ──

test('잘못된 한도 값과 하위 옵션 오타는 시작 시점에 실패한다', () => {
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
