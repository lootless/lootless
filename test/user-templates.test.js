// Templates users write (src/user-templates.js): a subset of Liquid that cannot run code, reads only the data's own
// values, escapes every output, and is bounded. LiquidJS's 2026 advisories are replayed as regressions: each class
// (a filter name reaching a prototype method, inherited array indices, amplifying filters, unbounded loops and ranges,
// files) is checked here.
import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import { parseTemplate, renderTemplate } from '../src/user-templates.js';
import { createTemplates } from '../src/templates.js';

const render = (t, data = {}, limits) => renderTemplate(parseTemplate(t, limits), data, limits);
const refused = (t, data, pattern, limits) => assert.throws(() => render(t, data, limits), (e) => e.code === 'ERR_LOOTLESS_TEMPLATE' && pattern.test(e.message), t);

const shop = { name: '<b>Ann</b>', items: [{ n: 'tea', p: 2 }, { n: 'cake', p: 5 }], tags: ['x', 'y'], o: { k: 1 }, when: '2026-12-20T10:05:00Z', zero: 0, empty: [] };

describe('[user-templates] the language', () => {
  test('output, loops, conditions, case, assign, capture, ranges, filters, whitespace control', () => {
    const cases = [
      ['Hi {{ name }}!', 'Hi &lt;b&gt;Ann&lt;/b&gt;!'],
      ['{% for i in items %}{{ forloop.index }}:{{ i.n | upcase }}={{ i.p | times: 2 }}{% unless forloop.last %}, {% endunless %}{% endfor %}', '1:TEA=4, 2:CAKE=10'],
      ['{% for i in items limit: 1 offset: 1 %}{{ i.n }}{% endfor %}|{% for t in tags reversed %}{{ t }}{% endfor %}', 'cake|yx'],
      ['{% if zero %}0 is true{% endif %} {% if missing %}x{% elsif o.k == 1 %}one{% else %}no{% endif %}', '0 is true one'],
      ['{% if tags contains "y" and o.k >= 1 or nil %}ok{% endif %}{% if empty == empty %}-empty{% endif %}', 'ok-empty'],
      ['{% assign t = tags | join: "-" | prepend: "[" | append: "]" %}{{ t }} {{ tags.size }} {{ tags.first }} {{ tags[-1] }} {{ o["k"] }}', '[x-y] 2 x y 1'],
      ['{% case o.k %}{% when 2 %}two{% when 1, 3 %}one{% else %}other{% endcase %}', 'one'],
      ['{% for i in (1..3) %}{{ i }}{% endfor %} {% for x in nothing %}a{% else %}none{% endfor %}', '123 none'],
      ['{{ when | date: "%Y-%m-%d %H:%M %b %a" }} {{ 10 | divided_by: 3 }} {{ 3.14159 | round: 2 }} {{ -3 | abs }}', '2026-12-20 10:05 Dec Sun 3 3.14 3'],
      ['{% capture c %}A{{ name | size }}{% endcapture %}{{ c }} {{- "  x  " -}} !', 'A10  x  !'],
      ['{% raw %}{{ shown }}{% endraw %}{% comment %}hidden{% endcomment %}', '{{ shown }}'],
      ['{{ items | map: "n" | sort | join: "," }} {{ items | where: "p", 5 | map: "n" | first }} {{ "a,b,a" | split: "," | uniq | size }}', 'cake,tea cake 2'],
      ['{{ "hello world" | truncate: 8 }} {{ "a b c d" | truncatewords: 2 }} {{ nil | default: "d" }} {{ " a " | strip }}', 'hello... a b... d a'],
      ['{{ "Tom & Jerry" | url_encode }} {{ name | escape }}', 'Tom+%26+Jerry &lt;b&gt;Ann&lt;/b&gt;'],
    ];
    for (const [t, want] of cases) assert.equal(render(t, shop), want, t);
  });

  test('mistakes are errors that name the line; no tag reads a file', () => {
    refused('a\nb {{ x | nope }}', {}, /^line 2: unknown filter "nope"/);
    refused('{% include "header" %}', {}, /unknown tag "include".*no include or render/);
    refused('{% render "x" %}{% layout "y" %}', {}, /unknown tag "render"/);
    refused('{% if a %}x', {}, /\{% if %\} is not closed with \{% endif %\}/);
    refused('{% endfor %}', {}, /unexpected \{% endfor %\}/);
    refused('{{ a', {}, /\{\{ is not closed/);
    refused('{{ a | truncate: 1, 2, 3 }}', {}, /takes 0 to 2 arguments/);
    refused('{% for x in a limit 2 %}{% endfor %}', {}, /expected ":"/);
  });
});

describe('[user-templates] what a template cannot reach', () => {
  test('nothing but own values: no constructor, prototype, method, or length of anything', () => {
    const t = '{{ o.constructor }}|{{ tags.constructor }}|{{ name.length }}|{{ o.__proto__ }}|{{ o.toString }}|{{ o.hasOwnProperty }}|{{ items | map: "constructor" | join }}|{{ items | sort: "toString" | size }}|{{ tags.prototype }}|{{ o.valueOf }}|{{ forloop }}';
    assert.equal(render(t, shop), '|||||| |2|||');
  });

  test('LiquidJS GHSA-gf2q-c269-pqgc (filter name valueOf → Function): a filter is one of a fixed list', () => {
    for (const name of ['valueOf', 'constructor', 'toString', '__proto__', 'hasOwnProperty', 'inspect', 'raw']) refused(`{%assign r=1|${name}%}{{r}}`, {}, /unknown filter/);
  });

  test('keys named like built-ins are data: an own __proto__ or constructor key is read as a value', () => {
    const data = JSON.parse('{"__proto__": {"x": "proto key"}, "constructor": "a constructor key"}');
    assert.equal(render('{{ __proto__.x }} / {{ constructor }}', data), 'proto key / a constructor key');
  });

  test('LiquidJS GHSA-fwxr-j5w2-587m (inherited array indices): a hole is nil, in every path', () => {
    const a = [];
    a.length = 2;
    Array.prototype[0] = 'POLLUTED';
    Object.prototype.secret = 'POLLUTED';
    try {
      const t = '{{ a[0] }}{{ a[-2] }}{{ a.first }}{{ a.last }}{{ a | first }}{{ a | join: "," }}{{ a | reverse | first }}{{ a | compact | size }}{% for x in a %}[{{ x }}]{% endfor %}{{ o.secret }}{{ a | sort | first }}{{ a | uniq | join }}{{ a | map: "x" | size }}';
      assert.equal(render(t, { a, o: {} }), ',0[][]2');
    } finally {
      delete Array.prototype[0];
      delete Object.prototype.secret;
    }
  });

  test('every output is escaped, and nothing turns that off', () => {
    assert.equal(render('{{ x }}{{ x | escape }}{{ x | append: "<i>" }}', { x: `<script>"'&` }), '&lt;script&gt;&quot;&#39;&amp;'.repeat(2) + '&lt;script&gt;&quot;&#39;&amp;&lt;i&gt;');
    refused('{{ x | raw }}', { x: '<b>' }, /unknown filter "raw"/);
  });

  test('replace_first does not read $& or $1 (GHSA-6q5m-63h6-5x4v)', () => {
    assert.equal(render('{{ "aaa" | replace_first: "a", "$&$&$&" }} {{ "ab" | replace: "a", "$1" }}', {}), '$&amp;$&amp;$&amp;aa $1b');
  });
});

describe('[user-templates] bounded', () => {
  test('steps: a loop, an empty loop body (GHSA-8xx9-69p8-7jp3), a range, a split list', () => {
    const big = { list: Array.from({ length: 5000 }, (_, i) => i) };
    refused('{% for a in list %}{% for b in list %}{% endfor %}{% endfor %}', big, /more than 100000 steps/);
    refused('{% for i in (1..1000000000) %}{% endfor %}', {}, /more than 100000 steps/);
    refused('{% for i in (-1000000000..1) %}{% endfor %}', {}, /more than 100000 steps/);
    assert.equal(render('{% for i in (1..-5) %}x{% endfor %}', {}), '');
    refused('{{ s | split: "" | size }}', { s: 'x'.repeat(200_000) }, /more than 100000 steps/);
  });

  test('strings: doubling, join, replace with an empty pattern, padding: refused before they grow past the limit', () => {
    refused('{% assign s = "ab" %}{% for i in (1..40) %}{% assign s = s | append: s %}{% endfor %}{{ s | size }}', {}, /longer than 1048576 characters/);
    refused('{{ s | replace: "", "xxxxxxxxxxxxxxxx" }}', { s: 'a'.repeat(100_000) }, /longer than 1048576/);
    refused('{{ l | join: s }}', { l: Array.from({ length: 1000 }, () => 'x'), s: 'y'.repeat(2000) }, /longer than 1048576/);
    // no width or padding flags in date (GHSA-hh27-hf48-9f5q): %10000d is text
    assert.equal(render('{{ d | date: "%10000d" }}', { d: '2026-01-02T00:00:00Z' }), '%10000d');
    refused('{{ d | date: f }}', { d: '2026-01-02', f: '%B'.repeat(101) }, /a format of more than 200 characters/);
    refused('{{ x }}', { x: 'y'.repeat(100) }, /longer than 50/, { outputBytes: 50 });
  });

  test('the template: its size and nesting', () => {
    refused('x'.repeat(70_000), {}, /longer than 65536 characters/);
    refused('{% if a %}'.repeat(40) + '{% endif %}'.repeat(40), {}, /nested deeper than 32/);
  });
});

describe('[user-templates] createTemplates().renderString', () => {
  const t = createTemplates({ timeoutMs: 2000, limits: { steps: 1000 } });
  after(() => t.close());

  test('renders in the template worker, without an engine; dates given as ISO strings', async () => {
    assert.equal(await t.renderString('{{ who }} on {{ when | date: "%Y" }}', { who: '<a>', when: new Date(Date.UTC(2031, 0, 1)) }), '&lt;a&gt; on 2031');
  });

  test('a mistake or a limit is an error with ERR_LOOTLESS_TEMPLATE; the next render works', async () => {
    await assert.rejects(t.renderString('{% for i in (1..5000) %}{% endfor %}', {}), (e) => e.code === 'ERR_LOOTLESS_TEMPLATE' && /template \(string\): line 1: the template took more than 1000 steps/.test(e.message));
    await assert.rejects(t.renderString('{{ x | eval }}', {}), { code: 'ERR_LOOTLESS_TEMPLATE' });
    assert.equal(await t.renderString('ok', {}), 'ok');
  });

  test('without an engine, views are refused, and no engine template comes from a string; limits are checked', async () => {
    assert.equal(t.renderEngineString, undefined);
    await assert.rejects(t.render('page', {}), /no views folder/);
    assert.throws(() => createTemplates({ views: './views' }), /a views folder needs an engine/);
    assert.throws(() => createTemplates({ limits: { step: 10 } }), /unknown limit "step"/);
    assert.throws(() => createTemplates({ limits: { steps: 0 } }), /limits\.steps must be a positive integer/);
  });
});

// An independent audit of this module (2026-12-20, AUDITS #25): each finding, tried again
describe('[user-templates] audit (2026-12-20)', () => {
  const fast = (t, data, pattern, ms = 1500) => {
    const start = performance.now();
    refused(t, data, pattern);
    const took = performance.now() - start;
    assert.ok(took < ms, `${t.slice(0, 60)}: ${Math.round(took)}ms`);
  };

  test('a range at 2^53 (n++ no longer moves): refused, not an endless loop that ended the process', () => {
    refused('{% for i in (9007199254740992..9007199254740992) %}{% endfor %}', {}, /two whole numbers/);
    assert.equal(render('{% for i in (9007199254740991..9007199254740991) %}{{ i }}{% endfor %}'), '9007199254740991');
  });

  test('strings that grow without append: truncatewords with a long ending, held across assigns', () => {
    let t = '{% assign a = "x x x" %}{% assign n = 3 %}';
    for (let i = 0; i < 24; i++) t += '{% assign m = n | minus: 1 %}{% assign a = a | truncatewords: m, a %}{% assign n = n | times: 2 | minus: 2 %}';
    fast(t, {}, /longer than 1048576|more than 100000 steps/);
  });

  test('what assign and capture hold, together, is bounded', () => {
    let t = '{% assign a = "x" %}{% for i in (1..19) %}{% assign a = a | append: a %}{% endfor %}';
    for (let i = 0; i < 200; i++) t += `{% assign v${i} = a | upcase %}`;
    fast(t, {}, /hold more than 4194304 characters|more than 100000 steps/);
  });

  test('work that one step used to hide is charged: limit 0, contains, case, long paths, big strings', () => {
    // nothing is copied: offset and limit over a long list cost nothing (52s before)
    const start = performance.now();
    assert.equal(render('{% for j in (1..49000) %}{% for i in (1..99999) limit: 0 %}{% endfor %}{% endfor %}'), '');
    assert.ok(performance.now() - start < 500);
    fast('{% for j in (1..30000) %}{% if l contains "zz" %}{% endif %}{% endfor %}', { l: Array.from({ length: 30000 }, () => 'a') }, /more than 100000 steps/);
    fast(`{% for j in (1..45000) %}{% case 0 %}{% when ${Array(15000).fill('1').join(',')} %}{% endcase %}{% endfor %}`, {}, /more than 100000 steps/);
    fast(`{% for j in (1..45000) %}{{ a${'.b'.repeat(30)} }}{% endfor %}`, { a: {} }, /more than 100000 steps/);
    fast('{% for j in (1..30000) %}{% assign b = a | upcase %}{% endfor %}', { a: 'x'.repeat(1_000_000) }, /more than 100000 steps/);
  });

  test('release-candidate audit: truncatewords scans only as far as the words it keeps, a step each', () => {
    const doubled = '{% assign s = "ab " %}' + '{% assign s = s | append: s %}'.repeat(18);
    const start = performance.now();
    assert.equal(render(doubled + '{% for i in (1..50) %}{% assign w = s | truncatewords: 1 %}{% endfor %}{{ w }}'), 'ab...');
    assert.ok(performance.now() - start < 1500, `${Math.round(performance.now() - start)}ms`);
    fast(doubled + '{{ s | truncatewords: 1000000 | size }}', {}, /more than 100000 steps/);
  });

  test('the lexer is linear on whitespace before {{-', () => {
    const start = performance.now();
    assert.equal(render(' '.repeat(65000) + 'x{{- 1 }}'), ' '.repeat(65000) + 'x1');
    assert.ok(performance.now() - start < 300);
  });

  test('nesting and chains are bounded in expressions and conditions, not by the stack', () => {
    refused(`{{ a${'[a'.repeat(40)}${']'.repeat(40)} }}`, {}, /nested deeper than 32/);
    refused(`{{ ${'('.repeat(30000)}1 }}`, {}, /nested deeper than 32/);
    refused(`{% if ${'a or '.repeat(13000)}a %}{% endif %}`, {}, /more than 32 terms/);
    assert.equal(render(`{% if ${'a or '.repeat(30)}b %}ok{% endif %}`, { b: 1 }), 'ok');
  });

  test('url_encode of a lone surrogate, and escaping counted before the escaped string is made', () => {
    assert.equal(render('{{ s | first | url_encode }}', { s: '\u{1F600}' }), '%EF%BF%BD');
    refused('{{ q }}', { q: '"'.repeat(2 ** 18) }, /longer than 1048576/);
  });

  test('the worker keeps parsed templates within a size: many large distinct templates do not fill it', async () => {
    const t = createTemplates({ timeoutMs: 5000 });
    try {
      const big = '{{a}}'.repeat(13000);
      for (let i = 0; i < 40; i++) assert.equal((await t.renderString(big + i, { a: 'x' })).length, 13000 + String(i).length);
    } finally {
      await t.close();
    }
  });
});
